<#
.SYNOPSIS
    Tenant-aware cleanup of stale Microsoft Intune/MDM state on Windows clients.

.DESCRIPTION
    Designed for authorized Local SYSTEM / Datto RMM execution on Windows client endpoints.
    Preserves healthy current-tenant enrollment and Hybrid Entra Join, removes stale/cross-tenant
    MDM state, backs up registry state, refreshes computer Group Policy, and triggers automatic
    MDM enrollment without forcing a reboot.

.NOTES
    Pilot before broad deployment. Review and adapt to your change-control requirements.
#>

[CmdletBinding()]
param(
    [string]$BackupRoot = "$env:ProgramData\EntraMdmCleanup",
    [int]$EnrollmentTaskWaitSeconds = 30
)

$ErrorActionPreference = 'SilentlyContinue'
$RunStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$RunPath = Join-Path $BackupRoot $RunStamp
New-Item -ItemType Directory -Path $RunPath -Force | Out-Null

function Write-Step {
    param([string]$Message)
    Write-Host "[$(Get-Date -Format 's')] $Message"
}

function Get-DsregValue {
    param([string]$Name,[string[]]$Lines)
    $Line = $Lines | Where-Object { $_ -match "^\s*$([regex]::Escape($Name))\s*:" } | Select-Object -First 1
    if ($Line) { return (($Line -split ':',2)[1]).Trim() }
    return $null
}

function Backup-RegKey {
    param([string]$NativePath,[string]$FileName)
    & reg.exe export $NativePath (Join-Path $RunPath $FileName) /y | Out-Null
}

Write-Step '=== ENTRA DEVICE REGISTRATION STALE MDM CLEANUP ==='

# Client-only safety gate.
$OS = Get-CimInstance Win32_OperatingSystem
if (-not $OS -or $OS.ProductType -ne 1) {
    Write-Step '[SKIP] Windows Server or Domain Controller detected. No remediation performed.'
    exit 0
}

# Identity inventory. This workflow intentionally does not leave/rejoin Entra or AD.
$Dsreg = @(dsregcmd /status)
$AzureAdJoined = Get-DsregValue -Name 'AzureAdJoined' -Lines $Dsreg
$DomainJoined = Get-DsregValue -Name 'DomainJoined' -Lines $Dsreg
$DeviceAuthStatus = Get-DsregValue -Name 'DeviceAuthStatus' -Lines $Dsreg
$CurrentTenantId = Get-DsregValue -Name 'TenantId' -Lines $Dsreg
$MdmUrl = Get-DsregValue -Name 'MdmUrl' -Lines $Dsreg

Write-Step "AzureAdJoined=$AzureAdJoined DomainJoined=$DomainJoined DeviceAuthStatus=$DeviceAuthStatus TenantId=$CurrentTenantId"

if ($DomainJoined -ne 'YES') {
    Write-Step '[SKIP] Device is not AD domain joined. This Hybrid endpoint remediation is not applicable.'
    exit 0
}

if ([string]::IsNullOrWhiteSpace($CurrentTenantId)) {
    Write-Step '[STOP] Current Entra tenant could not be determined. No destructive cleanup performed.'
    exit 30
}

# Capture pre-change evidence.
$Dsreg | Out-File (Join-Path $RunPath 'dsreg-before.txt') -Encoding utf8
Backup-RegKey 'HKLM\SOFTWARE\Microsoft\Enrollments' 'Enrollments.reg'
Backup-RegKey 'HKLM\SOFTWARE\Microsoft\Provisioning\OMADM' 'OMADM.reg'
Backup-RegKey 'HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Logger' 'OMADM-Logger.reg'
Backup-RegKey 'HKLM\SOFTWARE\Microsoft\OnlineManagement' 'OnlineManagement.reg'

# Ensure the known root-level blocker is not left set to 1.
$EnrollmentsRoot = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
$Root = Get-ItemProperty $EnrollmentsRoot -ErrorAction SilentlyContinue
if ($null -ne $Root.ExternallyManaged -and [int]$Root.ExternallyManaged -ne 0) {
    Write-Step "Changing root ExternallyManaged from $($Root.ExternallyManaged) to 0."
    Set-ItemProperty -Path $EnrollmentsRoot -Name ExternallyManaged -Type DWord -Value 0 -Force
}

# Discover real MDM enrollment roots. Generic Windows EnrollmentType=1 records are not automatically MDM records.
$EnrollmentObjects = foreach ($E in Get-ChildItem $EnrollmentsRoot -ErrorAction SilentlyContinue) {
    if ($E.PSChildName -eq 'Status') { continue }
    $P = Get-ItemProperty $E.PSPath -ErrorAction SilentlyContinue
    if ($P.UPN -or $P.DiscoveryServiceFullURL -or $P.AADTenantID) {
        [PSCustomObject]@{
            ID = $E.PSChildName
            UPN = $P.UPN
            ProviderID = $P.ProviderID
            EnrollmentType = $P.EnrollmentType
            EnrollmentState = $P.EnrollmentState
            ExternallyManaged = $P.ExternallyManaged
            DiscoveryURL = $P.DiscoveryServiceFullURL
            TenantID = $P.AADTenantID
        }
    }
}

$EnrollmentObjects | Format-List * | Out-String | Out-File (Join-Path $RunPath 'enrollments-before.txt') -Encoding utf8

# Protect healthy enrollment in the device's current tenant.
$Healthy = @($EnrollmentObjects | Where-Object {
    $_.TenantID -and
    $_.TenantID -eq $CurrentTenantId -and
    [int]$_.EnrollmentState -eq 1 -and
    $_.DiscoveryURL -match 'enrollment\.manage\.microsoft\.com'
})

# Stale candidate: explicitly belongs to a different tenant OR is a Microsoft MDM enrollment in a non-healthy state.
$Stale = @($EnrollmentObjects | Where-Object {
    $DifferentTenant = $_.TenantID -and $_.TenantID -ne $CurrentTenantId
    $IncompleteMicrosoftMdm = $_.DiscoveryURL -match 'enrollment\.manage\.microsoft\.com' -and [int]$_.EnrollmentState -ne 1
    $DifferentTenant -or $IncompleteMicrosoftMdm
})

if ($Healthy.Count -gt 0 -and $Stale.Count -eq 0) {
    Write-Step '[HEALTHY] Current-tenant MDM enrollment is healthy. No stale MDM cleanup required.'
    exit 0
}

$RemovedIDs = New-Object System.Collections.Generic.List[string]

foreach ($Enrollment in $Stale) {
    $ID = $Enrollment.ID
    if ($ID -notmatch '^[0-9A-Fa-f-]{36}$') {
        Write-Step "[SKIP] Invalid enrollment ID format: $ID"
        continue
    }

    Write-Step "Cleaning stale enrollment $ID Tenant=$($Enrollment.TenantID) State=$($Enrollment.EnrollmentState) UPN=$($Enrollment.UPN)"

    # Correlate any OMADM account certificate before deleting the account.
    $AccountPath = "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$ID"
    $Account = Get-ItemProperty $AccountPath -ErrorAction SilentlyContinue
    $CorrelatedThumbprint = $null
    if ($Account.SslClientCertReference -match '([0-9A-Fa-f]{40,64})$') {
        $CorrelatedThumbprint = $Matches[1].ToUpperInvariant()
    }

    # Remove only EnterpriseMgmt tasks whose path contains this enrollment GUID.
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -like "*$ID*" } |
        ForEach-Object {
            Write-Step "Removing task $($_.TaskPath)$($_.TaskName)"
            Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false
        }

    $Paths = @(
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$ID",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions\$ID",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Logger\$ID",
        "HKLM:\SOFTWARE\Microsoft\Enrollments\Status\$ID",
        "HKLM:\SOFTWARE\Microsoft\Enrollments\$ID"
    )

    foreach ($Path in $Paths) {
        if (Test-Path $Path) {
            Write-Step "Removing $Path"
            Remove-Item $Path -Recurse -Force
        }
    }

    # Remove the exact certificate referenced by this stale OMADM account if present.
    if ($CorrelatedThumbprint) {
        $Cert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $CorrelatedThumbprint -and $_.Issuer -match 'Intune|Device Management|MDM' } |
            Select-Object -First 1
        if ($Cert) {
            Write-Step "Removing certificate correlated to stale enrollment: $($Cert.Thumbprint)"
            Remove-Item $Cert.PSPath -Force
        }
    }

    $RemovedIDs.Add($ID)
}

# Clear CurrentEnrollmentId only if it references an enrollment we just removed.
$LoggerPath = 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Logger'
$CurrentEnrollmentId = (Get-ItemProperty $LoggerPath -ErrorAction SilentlyContinue).CurrentEnrollmentId
if ($CurrentEnrollmentId -and $RemovedIDs.Contains([string]$CurrentEnrollmentId)) {
    Write-Step "Clearing stale CurrentEnrollmentId=$CurrentEnrollmentId"
    Remove-ItemProperty -Path $LoggerPath -Name CurrentEnrollmentId -Force
}

# Remove expired Microsoft MDM certificates. Valid certificates are preserved unless directly correlated above.
$ExpiredMdmCerts = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object {
    $_.Issuer -match 'Microsoft Intune MDM Device CA|Microsoft Device Management Device CA|MDM' -and
    $_.NotAfter -lt (Get-Date)
})
foreach ($Cert in $ExpiredMdmCerts) {
    Write-Step "Removing expired MDM certificate $($Cert.Thumbprint), expired $($Cert.NotAfter)"
    Remove-Item $Cert.PSPath -Force
}

# OnlineManagement is legacy enrollment residue. Only remove it when stale MDM state was actually cleaned.
if ($RemovedIDs.Count -gt 0 -and (Test-Path 'HKLM:\SOFTWARE\Microsoft\OnlineManagement')) {
    Write-Step 'Removing stale OnlineManagement enrollment state.'
    Remove-Item 'HKLM:\SOFTWARE\Microsoft\OnlineManagement' -Recurse -Force
}

Write-Step 'Preserving Active Directory membership and Entra/Hybrid device registration.'

# Refresh policy so the supported MDM auto-enrollment GPO can recreate its enrollment task.
Write-Step 'Refreshing computer Group Policy.'
& gpupdate.exe /target:computer /force | Out-String | ForEach-Object { if ($_) { Write-Host $_ } }

Start-Sleep -Seconds $EnrollmentTaskWaitSeconds

$AutoEnrollTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $_.TaskName -like '*automatically enrolling*' -and
    $_.Actions.Execute -match 'deviceenroller\.exe'
})

if ($AutoEnrollTasks.Count -gt 0) {
    foreach ($Task in $AutoEnrollTasks) {
        Write-Step "Triggering $($Task.TaskPath)$($Task.TaskName)"
        Start-ScheduledTask -InputObject $Task
    }
    Start-Sleep -Seconds 15
} else {
    Write-Step '[PENDING] Automatic MDM enrollment task has not been recreated yet.'
}

# Post-change evidence.
$DsregAfter = @(dsregcmd /status)
$DsregAfter | Out-File (Join-Path $RunPath 'dsreg-after.txt') -Encoding utf8

$TaskResults = foreach ($Task in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {$_.TaskName -like '*automatically enrolling*'})) {
    $Info = $Task | Get-ScheduledTaskInfo
    [PSCustomObject]@{
        TaskPath = $Task.TaskPath
        TaskName = $Task.TaskName
        LastRunTime = $Info.LastRunTime
        LastTaskResult = ('0x{0:X8}' -f ($Info.LastTaskResult -band 0xffffffff))
    }
}
$TaskResults | Format-List * | Out-String | Out-File (Join-Path $RunPath 'autoenrollment-after.txt') -Encoding utf8

$InteractionRequired = $false
$Since = (Get-Date).AddMinutes(-10)
$AadEvents = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AAD/Operational'; StartTime=$Since} -ErrorAction SilentlyContinue | Where-Object {
    $_.Message -match '0xCAA2000C|interaction_required|AADSTS50076'
})
if ($AadEvents.Count -gt 0) { $InteractionRequired = $true }

$NewHealthy = @(foreach ($E in Get-ChildItem $EnrollmentsRoot -ErrorAction SilentlyContinue) {
    $P = Get-ItemProperty $E.PSPath -ErrorAction SilentlyContinue
    if ($P.AADTenantID -eq $CurrentTenantId -and [int]$P.EnrollmentState -eq 1 -and $P.DiscoveryServiceFullURL -match 'enrollment\.manage\.microsoft\.com') {
        $E.PSChildName
    }
})

if ($NewHealthy.Count -gt 0) {
    Write-Step '[SUCCESS] Healthy current-tenant MDM enrollment detected.'
    exit 0
}

if ($InteractionRequired -or ($TaskResults.LastTaskResult -contains '0x8018002A')) {
    Write-Step '[AUTH REQUIRED] Local stale MDM state is clean, but enrollment requires user authentication/MFA. Do not repeat cleanup.'
    exit 20
}

if ($RemovedIDs.Count -gt 0) {
    Write-Step "[CLEANED] Removed stale enrollment IDs: $($RemovedIDs -join ', '). Enrollment may still be pending."
    exit 40
}

Write-Step '[NO CHANGE] No stale MDM enrollment matching the cleanup criteria was detected.'
exit 0
