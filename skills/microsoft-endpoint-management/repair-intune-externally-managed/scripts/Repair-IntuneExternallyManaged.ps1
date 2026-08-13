[CmdletBinding()]
param(
    [ValidateSet('Audit','Remediate')] [string]$Mode = 'Audit',
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [switch]$ConfirmChange,
    [string]$OutputDirectory = "$env:ProgramData\IntuneExternallyManagedRepair"
)

$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$log=Join-Path $OutputDirectory "ExternallyManaged-$env:COMPUTERNAME-$stamp.log"
function Log([string]$m){$x="$(Get-Date -Format o) [$Mode] $m";Add-Content -LiteralPath $log -Value $x;Write-Output $x}
function DsValue([string[]]$lines,[string]$name){$x=$lines|Where-Object{$_ -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"}|Select-Object -First 1;if($x -and $x -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"){$Matches[1].Trim()}}

try {
    $product=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName
    if($product -match 'Server'){Log 'SKIP_WINDOWS_SERVER';exit 0}
    $raw=@(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1|ForEach-Object{$_.ToString()})
    $tenantText=DsValue $raw 'TenantId';$tenant=[guid]::Empty
    $identitySafe=(DsValue $raw 'DomainJoined') -eq 'YES' -and (DsValue $raw 'AzureAdJoined') -eq 'YES' -and (DsValue $raw 'DeviceAuthStatus') -match '(?i)^SUCCESS' -and [guid]::TryParse($tenantText,[ref]$tenant) -and $tenant -eq $ExpectedTenantId
    if(-not $identitySafe){Log 'SKIP_IDENTITY_OR_TENANT_GATE';exit 20}
    $policyPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'
    $enrollPath='HKLM:\SOFTWARE\Microsoft\Enrollments'
    $policy=Get-ItemProperty $policyPath -ErrorAction SilentlyContinue
    if($policy.AutoEnrollMDM -ne 1){Log 'SKIP_AUTOENROLLMDM_NOT_1';exit 20}
    $root=Get-ItemProperty $enrollPath -ErrorAction SilentlyContinue
    $external=$root.ExternallyManaged
    $task=Get-ScheduledTask -ErrorAction SilentlyContinue|Where-Object{$_.TaskName -like '*automatically enrolling in MDM from AAD*'}|Select-Object -First 1
    $taskResult=$null;if($task){$i=$task|Get-ScheduledTaskInfo;$taskResult='0x{0:X8}' -f ($i.LastTaskResult -band 0xffffffff)}
    Log "Computer=$env:COMPUTERNAME OS=$product Tenant=$tenantText AutoEnrollMDM=$($policy.AutoEnrollMDM) ExternallyManaged=$external TaskResult=$taskResult"
    if($null -eq $external){Log 'SKIP_VALUE_ABSENT_DO_NOT_CREATE';exit 0}
    if($external -eq 0){Log 'HEALTHY_VALUE_ALREADY_0';exit 0}
    if($external -ne 1){Log "SKIP_UNEXPECTED_VALUE_$external";exit 20}
    if($Mode -eq 'Audit'){Log 'CANDIDATE_WOULD_CHANGE_1_TO_0';exit 10}
    if(-not $ConfirmChange){throw 'Remediate requires -ConfirmChange'}
    if([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne 'NT AUTHORITY\SYSTEM'){throw 'Run remediation as Local SYSTEM through Datto RMM'}
    $backup=Join-Path $OutputDirectory "Enrollments-$env:COMPUTERNAME-$stamp.reg"
    & reg.exe export 'HKLM\SOFTWARE\Microsoft\Enrollments' $backup /y | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Registry backup failed'}
    Set-ItemProperty -LiteralPath $enrollPath -Name ExternallyManaged -Value 0 -Type DWord
    $verify=(Get-ItemProperty -LiteralPath $enrollPath).ExternallyManaged
    if($verify -ne 0){throw "Verification failed; actual=$verify"}
    Log "SUCCESS_CHANGED_1_TO_0 Backup=$backup NoReboot=True"
    exit 0
} catch {Log "ERROR: $($_.Exception.Message)";exit 30}
