[CmdletBinding()]
param(
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9._ -]{1,80}$')] [string]$CustomerLabel,
    [string]$OutputDirectory = "$env:ProgramData\IntuneHybridPrerequisites",
    [switch]$SkipConnectivityTests,
    [switch]$IncludeUserIdentifiers
)

$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$base="Prerequisites-$env:COMPUTERNAME-$stamp"
$log=Join-Path $OutputDirectory "$base.log"
$csv=Join-Path $OutputDirectory "$base.csv"
$json=Join-Path $OutputDirectory "$base.json"
function Log([string]$m){$x="$(Get-Date -Format o) [AUDIT] $m";Add-Content -LiteralPath $log -Value $x;Write-Output $x}
function DsValue([string[]]$lines,[string]$name){$x=$lines|Where-Object{$_ -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"}|Select-Object -First 1;if($x -and $x -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"){return $Matches[1].Trim()};return $null}

try {
    $os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $isServer=$os.ProductName -match 'Server'
    $ds=@(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1|ForEach-Object{$_.ToString()})
    $state=[ordered]@{DomainJoined=DsValue $ds 'DomainJoined';AzureAdJoined=DsValue $ds 'AzureAdJoined';DomainName=DsValue $ds 'DomainName';DeviceId=DsValue $ds 'DeviceId';DeviceAuthStatus=DsValue $ds 'DeviceAuthStatus';TenantId=DsValue $ds 'TenantId';TenantName=DsValue $ds 'TenantName';MdmUrl=DsValue $ds 'MdmUrl'}
    if($IncludeUserIdentifiers){$state.UserIdentity=DsValue $ds 'User Identity'}
    $tenant=[guid]::Empty;$validTenant=[guid]::TryParse($state.TenantId,[ref]$tenant);$tenantMatch=$validTenant -and $tenant -eq $ExpectedTenantId

    $policyPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'
    $policy=Get-ItemProperty $policyPath -ErrorAction SilentlyContinue
    $enrollPath='HKLM:\SOFTWARE\Microsoft\Enrollments'
    $root=Get-ItemProperty $enrollPath -ErrorAction SilentlyContinue
    $external=$root.ExternallyManaged

    $enrollments=@(Get-ChildItem $enrollPath -ErrorAction SilentlyContinue|ForEach-Object{$p=Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue;[pscustomobject]@{EnrollmentId=$_.PSChildName;ProviderID=$p.ProviderID;EnrollmentType=$p.EnrollmentType;EnrollmentState=$p.EnrollmentState;DiscoveryURL=$p.DiscoveryServiceFullURL;UPN=if($IncludeUserIdentifiers){$p.UPN}else{$null}}})
    $tasks=@(Get-ScheduledTask -ErrorAction SilentlyContinue|Where-Object{$_.TaskPath -like '\Microsoft\Windows\EnterpriseMgmt\*'}|ForEach-Object{$i=$_|Get-ScheduledTaskInfo;[pscustomobject]@{TaskName=$_.TaskName;TaskPath=$_.TaskPath;State=$_.State.ToString();LastRunTime=$i.LastRunTime;LastTaskResult=('0x{0:X8}' -f ($i.LastTaskResult -band 0xffffffff))}})
    $certs=@(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue|Where-Object{$_.Issuer -match '(?i)Intune|Device Management|MDM'}|ForEach-Object{[pscustomobject]@{Subject=$_.Subject;Issuer=$_.Issuer;Thumbprint=$_.Thumbprint;NotBefore=$_.NotBefore;NotAfter=$_.NotAfter;Expired=$_.NotAfter -lt (Get-Date);HasPrivateKey=$_.HasPrivateKey}})
    $omadmIds=@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' -ErrorAction SilentlyContinue|Select-Object -ExpandProperty PSChildName)
    $enrollmentIds=@($enrollments.EnrollmentId)
    $orphanOmadmIds=@($omadmIds|Where-Object{$_ -notin $enrollmentIds})

    $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin';Id=75,76,7016} -MaxEvents 50 -ErrorAction SilentlyContinue|ForEach-Object{[pscustomobject]@{TimeCreated=$_.TimeCreated;Id=$_.Id;Level=$_.LevelDisplayName;Message=$_.Message}})
    $alreadyEnrolledEvents=@($events|Where-Object{$_.Id -eq 7016 -and $_.Message -match '2149056522|0x8018000A|8018000A'})
    $alreadyEnrolledTasks=@($tasks|Where-Object{$_.TaskName -like '*automatically enrolling*' -and $_.LastTaskResult -eq '0x8018000A'})
    $connectivity=@()
    if(-not $SkipConnectivityTests){foreach($hostName in @('enterpriseregistration.windows.net','login.microsoftonline.com','enrollment.manage.microsoft.com')){$t=Test-NetConnection $hostName -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue;$connectivity+=[pscustomobject]@{Host=$hostName;Tcp443=[bool]$t}}}

    $classification='MANUAL_REVIEW'
    if($isServer){$classification='WINDOWS_SERVER'}
    elseif(-not $tenantMatch){$classification='TENANT_MISMATCH'}
    elseif($state.DomainJoined -ne 'YES' -or $state.AzureAdJoined -ne 'YES'){$classification='NOT_HYBRID'}
    elseif($state.DeviceAuthStatus -match '(?i)FAILED.*(disabled|deleted)|device is either disabled or deleted'){$classification='HYBRID_IDENTITY_FAILED_DISABLED_DELETED'}
    elseif($state.DeviceAuthStatus -match '(?i)^SUCCESS' -and $policy.AutoEnrollMDM -eq 1 -and $external -eq 1){$classification='EXTERNALLY_MANAGED_BLOCKER'}
    elseif($state.DeviceAuthStatus -match '(?i)^SUCCESS' -and $policy.AutoEnrollMDM -eq 1 -and ($alreadyEnrolledEvents.Count -gt 0 -or $alreadyEnrolledTasks.Count -gt 0)){$classification='STALE_MDM_ALREADY_ENROLLED'}
    elseif($state.DeviceAuthStatus -match '(?i)^SUCCESS' -and $orphanOmadmIds.Count -gt 0 -and @($certs|Where-Object Expired).Count -gt 0){$classification='POSSIBLE_ORPHANED_MDM'}
    elseif($state.DeviceAuthStatus -match '(?i)^SUCCESS'){$classification='HEALTHY_HYBRID_REVIEW_INTUNE'}

    $summary=[pscustomobject]@{EvidenceTimeUtc=(Get-Date).ToUniversalTime().ToString('o');CustomerLabel=$CustomerLabel;ComputerName=$env:COMPUTERNAME;ProductName=$os.ProductName;Classification=$classification;ExpectedTenantId=$ExpectedTenantId.ToString();ObservedTenantId=$state.TenantId;TenantMatch=$tenantMatch;DomainJoined=$state.DomainJoined;AzureAdJoined=$state.AzureAdJoined;DeviceId=$state.DeviceId;DeviceAuthStatus=$state.DeviceAuthStatus;MdmUrlPresent=-not[string]::IsNullOrWhiteSpace($state.MdmUrl);AutoEnrollMDM=$policy.AutoEnrollMDM;UseAADCredentialType=$policy.UseAADCredentialType;ExternallyManaged=$external;EnrollmentCount=$enrollments.Count;EnterpriseMgmtTaskCount=$tasks.Count;MdmCertificateCount=$certs.Count;ExpiredMdmCertificateCount=@($certs|Where-Object Expired).Count;OrphanOmadmIdCount=$orphanOmadmIds.Count;Event75Count=@($events|Where-Object Id -eq 75).Count;Event76Count=@($events|Where-Object Id -eq 76).Count;Event7016AlreadyEnrolledCount=$alreadyEnrolledEvents.Count;Task8018000ACount=$alreadyEnrolledTasks.Count;ReadOnly=$true}
    $detail=[ordered]@{Summary=$summary;DeviceState=$state;EnrollmentPolicy=[ordered]@{AutoEnrollMDM=$policy.AutoEnrollMDM;UseAADCredentialType=$policy.UseAADCredentialType;MDMApplicationId=$policy.MDMApplicationId;ExternallyManaged=$external};Enrollments=$enrollments;EnterpriseMgmtTasks=$tasks;MdmCertificates=$certs;OmadmAccountIds=$omadmIds;OmadmIdsMissingCoreEnrollment=$orphanOmadmIds;EnrollmentEvents=$events;Connectivity=$connectivity}
    $summary|Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    $detail|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $json -Encoding UTF8
    Log "Classification=$classification TenantMatch=$tenantMatch ReadOnly=True CSV=$csv JSON=$json"
    Write-Output "DATTO_RESULT=$($summary|ConvertTo-Json -Compress)"
    if($classification -in @('HYBRID_IDENTITY_FAILED_DISABLED_DELETED','EXTERNALLY_MANAGED_BLOCKER','STALE_MDM_ALREADY_ENROLLED','POSSIBLE_ORPHANED_MDM')){exit 10}
    if($classification -eq 'HEALTHY_HYBRID_REVIEW_INTUNE'){exit 0}
    exit 20
} catch {Log "ERROR: $($_.Exception.Message)";exit 30}
