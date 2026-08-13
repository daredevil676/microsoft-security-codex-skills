[CmdletBinding()]
param(
    [ValidateSet('Audit','Remediate')]
    [string]$Mode = 'Audit',
    [Parameter(Mandatory)] [string]$ExpectedComputerName,
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [Parameter(Mandatory)] [guid]$OrphanedEnrollmentId,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Fa-f0-9]{40}$')] [string]$ExpiredCertificateThumbprint,
    [switch]$ConfirmNoActiveIntuneRecord,
    [switch]$ConfirmTargetedCleanup,
    [ValidateRange(60,1800)] [int]$VerificationTimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData "IntuneOrphanRepair\$(Get-Date -Format yyyyMMdd-HHmmss)"
New-Item -ItemType Directory -Path $root -Force | Out-Null
$log = Join-Path $root 'Repair.log'
function Log([string]$m) { $x="$(Get-Date -Format o) [$Mode] $m"; Add-Content -LiteralPath $log -Value $x; Write-Host $x }
function DsValue([string[]]$lines,[string]$name) { $x=$lines|Where-Object{$_ -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"}|Select-Object -First 1; if($x -and $x -match "^\s*$([regex]::Escape($name))\s*:\s*(.*?)\s*$"){$Matches[1].Trim()} }

try {
    $ds = @(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1 | ForEach-Object {$_.ToString()})
    $state = [pscustomobject]@{ DomainJoined=DsValue $ds 'DomainJoined'; AzureAdJoined=DsValue $ds 'AzureAdJoined'; DeviceAuthStatus=DsValue $ds 'DeviceAuthStatus'; TenantId=DsValue $ds 'TenantId'; DeviceId=DsValue $ds 'DeviceId' }
    $tenant=[guid]::Empty
    $safeIdentity = $env:COMPUTERNAME -ieq $ExpectedComputerName -and $state.DomainJoined -eq 'YES' -and $state.AzureAdJoined -eq 'YES' -and $state.DeviceAuthStatus -match '(?i)^SUCCESS' -and [guid]::TryParse($state.TenantId,[ref]$tenant) -and $tenant -eq $ExpectedTenantId
    if(-not $safeIdentity){ throw "Identity gate failed: $($state|ConvertTo-Json -Compress)" }

    $eid=$OrphanedEnrollmentId.ToString().ToUpperInvariant()
    $taskPath="\Microsoft\Windows\EnterpriseMgmt\$eid\"
    $tasks=@(Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue)
    $cert=Get-ChildItem "Cert:\LocalMachine\My\$ExpiredCertificateThumbprint" -ErrorAction SilentlyContinue
    $core="HKLM:\SOFTWARE\Microsoft\Enrollments\$eid"
    $sccm=@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | Where-Object {(Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'WMI_Bridge_SCCM_Server'})
    $omadm=@(
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$eid",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Logger\$eid",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions\$eid"
    )
    $existingOmadm=@($omadm|Where-Object{Test-Path -LiteralPath $_})
    $safeOrphan = -not (Test-Path -LiteralPath $core) -and $tasks.Count -gt 0 -and $existingOmadm.Count -gt 0 -and $cert -and $cert.NotAfter -lt (Get-Date)
    Log "Identity=$($state|ConvertTo-Json -Compress)"
    Log "Orphan gates: CoreMissing=$(-not(Test-Path $core)); Tasks=$($tasks.Count); OMADM=$($existingOmadm.Count); CertExpired=$($cert.NotAfter -lt (Get-Date)); SCCMRecords=$($sccm.Count)"
    if(-not $safeOrphan){ throw 'Orphan-state gates did not all pass; no changes allowed.' }
    if($Mode -eq 'Audit'){ Log "AUDIT PASS: exact orphan is eligible; backups at $root; no changes made."; exit 10 }
    if(-not $ConfirmTargetedCleanup -or -not $ConfirmNoActiveIntuneRecord){throw 'Remediate requires -ConfirmTargetedCleanup and -ConfirmNoActiveIntuneRecord'}
    if([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne 'NT AUTHORITY\SYSTEM'){throw 'Remediation must run as Local SYSTEM (for example through Datto RMM).'}

    # Back up exact task definitions and registry branches before removal.
    foreach($t in $tasks){ Export-ScheduledTask -InputObject $t | Set-Content -LiteralPath (Join-Path $root ("Task-"+($t.TaskName -replace '[^a-zA-Z0-9._-]','_')+'.xml')) -Encoding UTF8 }
    $native=@(
        "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$eid",
        "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Logger\$eid",
        "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions\$eid"
    )
    foreach($key in $native){ & reg.exe export $key (Join-Path $root (($key.Split('\')[-2..-1] -join '-')+'.reg')) /y | Out-Null; if($LASTEXITCODE -ne 0){throw "Registry backup failed for $key"} }
    $cert | Export-Certificate -FilePath (Join-Path $root 'Expired-MDM-Certificate.cer') -Force | Out-Null
    $state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'PreRepair-DsReg.json')

    foreach($t in $tasks){ Unregister-ScheduledTask -InputObject $t -Confirm:$false }
    foreach($p in $existingOmadm){ Remove-Item -LiteralPath $p -Recurse -Force }
    Remove-Item -LiteralPath "Cert:\LocalMachine\My\$ExpiredCertificateThumbprint" -Force
    Log 'Removed only the approved orphan tasks, its three OMADM branches, and expired MDM certificate. SCCM and Hybrid Join were untouched.'

    $auto=Get-ScheduledTask -TaskPath '\Microsoft\Windows\EnterpriseMgmt\' -TaskName 'Schedule created by enrollment client for automatically enrolling in MDM from AAD' -ErrorAction Stop
    Start-ScheduledTask -InputObject $auto
    $deadline=(Get-Date).AddSeconds($VerificationTimeoutSeconds)
    do {
        Start-Sleep -Seconds 15
        $newEnroll=@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ne $eid -and (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -match '(?i)MS DM Server|Intune' })
        $newCert=@(Get-ChildItem Cert:\LocalMachine\My | Where-Object {$_.Thumbprint -ne $ExpiredCertificateThumbprint -and $_.Issuer -match '(?i)Microsoft (Intune )?MDM|Microsoft Device Management' -and $_.NotAfter -gt (Get-Date)})
        $success=@(Get-WinEvent -LogName 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin' -MaxEvents 30 -ErrorAction SilentlyContinue | Where-Object {$_.Id -eq 75 -and $_.TimeCreated -gt (Get-Date).AddMinutes(-15)})
        if($newEnroll.Count -gt 0 -and $newCert.Count -gt 0 -and $success.Count -gt 0){Log "SUCCESS: new enrollment=$($newEnroll[0].PSChildName), certificate=$($newCert[0].Thumbprint), Event 75 present. No reboot requested.";exit 0}
    } while((Get-Date)-lt $deadline)
    Log 'PENDING: cleanup completed, but fresh Intune enrollment did not fully verify in this window. Do not repeat cleanup; check Event ID 76, licensing/scope, user sign-in and Conditional Access.'
    exit 40
} catch { Log "ERROR: $($_.Exception.Message)"; exit 30 }
