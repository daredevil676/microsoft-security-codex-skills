[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Remediate')]
    [string]$Mode = 'Audit',
    [Parameter(Mandatory)] [string]$ExpectedComputerName,
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [Parameter(Mandatory)] [guid]$EnrollmentId,
    [Parameter(Mandatory)] [ValidatePattern('^[A-Fa-f0-9]{40}$')] [string]$ExpiredCertificateThumbprint,
    [switch]$ConfirmNoActiveIntuneRecord,
    [switch]$ConfirmTargetedCleanup,
    [ValidateRange(60, 1800)] [int]$VerificationTimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'
$runRoot = Join-Path $env:ProgramData "IntuneStaleRepair\$(Get-Date -Format yyyyMMdd-HHmmss)"
New-Item -ItemType Directory -Path $runRoot -Force | Out-Null
$logPath = Join-Path $runRoot 'Repair.log'
$evidencePath = Join-Path $runRoot 'Evidence.json'

function Write-RepairLog([string]$Message) {
    $line = "$(Get-Date -Format o) [$Mode] $Message"
    Add-Content -LiteralPath $logPath -Value $line
    Write-Host $line
}

function Get-DsValue([string[]]$Lines, [string]$Name) {
    $line = $Lines | Where-Object { $_ -match "^\s*$([regex]::Escape($Name))\s*:\s*(.*?)\s*$" } | Select-Object -First 1
    if ($line -and $line -match "^\s*$([regex]::Escape($Name))\s*:\s*(.*?)\s*$") {
        return $Matches[1].Trim()
    }
    return $null
}

function Convert-ToHexResult([long]$Value) {
    return ('0x{0:X8}' -f ($Value -band 0xffffffffL))
}

function Export-RegistryKey([string]$NativePath, [string]$Name) {
    $destination = Join-Path $runRoot "$Name.reg"
    & reg.exe export $NativePath $destination /y | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $destination)) {
        throw "Registry backup failed for $NativePath"
    }
}

try {
    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.ProductType -ne 1) { throw 'Windows Server or domain-controller operating systems are out of scope.' }

    $dsLines = @(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1 | ForEach-Object { $_.ToString() })
    $state = [pscustomobject]@{
        ComputerName     = $env:COMPUTERNAME
        DomainJoined     = Get-DsValue $dsLines 'DomainJoined'
        AzureAdJoined    = Get-DsValue $dsLines 'AzureAdJoined'
        DeviceAuthStatus = Get-DsValue $dsLines 'DeviceAuthStatus'
        TenantId         = Get-DsValue $dsLines 'TenantId'
        DeviceId         = Get-DsValue $dsLines 'DeviceId'
    }

    $observedTenant = [guid]::Empty
    $identitySafe =
        $env:COMPUTERNAME -ieq $ExpectedComputerName -and
        $state.DomainJoined -eq 'YES' -and
        $state.AzureAdJoined -eq 'YES' -and
        $state.DeviceAuthStatus -match '(?i)^SUCCESS' -and
        [guid]::TryParse($state.TenantId, [ref]$observedTenant) -and
        $observedTenant -eq $ExpectedTenantId
    if (-not $identitySafe) { throw "Healthy Hybrid identity gate failed: $($state | ConvertTo-Json -Compress)" }

    $id = $EnrollmentId.ToString().ToUpperInvariant()
    $thumbprint = $ExpiredCertificateThumbprint.ToUpperInvariant()
    $enrollmentPath = "HKLM:\SOFTWARE\Microsoft\Enrollments\$id"
    $statusPath = "HKLM:\SOFTWARE\Microsoft\Enrollments\Status\$id"
    $omadmPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$id",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions\$id",
        "HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Logger\$id"
    )
    $existingRegistryPaths = @($enrollmentPath, $statusPath) + @($omadmPaths) |
        Where-Object { Test-Path -LiteralPath $_ }

    $externallyManaged = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Enrollments' -Name ExternallyManaged -ErrorAction SilentlyContinue).ExternallyManaged
    if ($externallyManaged -eq 1) { throw 'ExternallyManaged=1 is a different repair class; no stale-state cleanup allowed.' }

    $allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    $targetTaskPath = "\Microsoft\Windows\EnterpriseMgmt\$id\"
    $targetTasks = @($allTasks | Where-Object { $_.TaskPath -ieq $targetTaskPath })
    $autoTasks = @($allTasks | Where-Object {
        $_.TaskName -like '*automatically enrolling*' -and $_.TaskPath -notlike "*\$id\*"
    })
    if ($autoTasks.Count -ne 1) { throw "Expected exactly one non-target automatic MDM enrollment task; found $($autoTasks.Count)." }

    $autoTaskInfo = $autoTasks[0] | Get-ScheduledTaskInfo
    $autoTaskHex = Convert-ToHexResult ([long]$autoTaskInfo.LastTaskResult)
    $eventSince = (Get-Date).AddDays(-7)
    $mdmEvents = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'
        StartTime = $eventSince
    } -ErrorAction SilentlyContinue | Select-Object -First 500)
    $alreadyEnrolledEvents = @($mdmEvents | Where-Object {
        $_.Id -eq 7016 -and ($_.Message -match '2149056522|0x8018000A|8018000A')
    })
    $alreadyEnrolledGate = $alreadyEnrolledEvents.Count -gt 0 -or $autoTaskHex -eq '0x8018000A'
    if (-not $alreadyEnrolledGate) { throw 'No current 0x8018000A/2149056522 already-enrolled evidence was found.' }

    $currentEnrollmentRefs = @()
    $trackedRoot = 'HKLM:\SOFTWARE\Microsoft\EnterpriseResourceManager\Tracked'
    if (Test-Path -LiteralPath $trackedRoot) {
        $currentEnrollmentRefs = @(Get-ChildItem -LiteralPath $trackedRoot -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object {
                $item = Get-ItemProperty -LiteralPath $_.PSPath -Name CurrentEnrollmentId -ErrorAction SilentlyContinue
                if ($item.CurrentEnrollmentId -and $item.CurrentEnrollmentId.ToString() -ieq $id) {
                    [pscustomobject]@{ Path = $_.PSPath; RegistryPath = $_.Name; Value = $item.CurrentEnrollmentId.ToString() }
                }
            })
    }

    # Fail closed if more than one enrollment ID is independently correlated.
    $allGuidIds = @()
    foreach ($rootPath in @(
        'HKLM:\SOFTWARE\Microsoft\Enrollments',
        'HKLM:\SOFTWARE\Microsoft\Enrollments\Status',
        'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts',
        'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions',
        'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Logger'
    )) {
        if (Test-Path -LiteralPath $rootPath) {
            $allGuidIds += @(Get-ChildItem -LiteralPath $rootPath -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -match '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' } |
                ForEach-Object { $_.PSChildName.ToUpperInvariant() })
        }
    }
    $allGuidIds += @($allTasks | Where-Object { $_.TaskPath -match '\\EnterpriseMgmt\\([0-9A-Fa-f-]{36})\\' } |
        ForEach-Object { if ($_.TaskPath -match '\\EnterpriseMgmt\\([0-9A-Fa-f-]{36})\\') { $Matches[1].ToUpperInvariant() } } |
        Select-Object -Unique)
    if (Test-Path -LiteralPath $trackedRoot) {
        $allGuidIds += @(Get-ChildItem -LiteralPath $trackedRoot -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object {
                $tracked = Get-ItemProperty -LiteralPath $_.PSPath -Name CurrentEnrollmentId -ErrorAction SilentlyContinue
                if ($tracked.CurrentEnrollmentId -match '^[0-9A-Fa-f-]{36}$') { $tracked.CurrentEnrollmentId.ToUpperInvariant() }
            } | Select-Object -Unique)
    }
    $correlatedIds = @($allGuidIds | Group-Object | Where-Object { $_.Count -ge 2 } | Select-Object -ExpandProperty Name)
    if ($correlatedIds.Count -ne 1 -or $correlatedIds[0] -ine $id) {
        throw "Expected exactly one correlated enrollment ID matching $id; observed: $($correlatedIds -join ', ')."
    }

    $certificate = Get-ChildItem "Cert:\LocalMachine\My\$thumbprint" -ErrorAction SilentlyContinue
    if (-not $certificate) { throw 'The exact approved certificate thumbprint does not exist in LocalMachine\My.' }
    if ($certificate.NotAfter -ge (Get-Date)) { throw 'The exact approved certificate is not expired; deletion is prohibited.' }

    $surfaceCount = 0
    if (Test-Path -LiteralPath $enrollmentPath) { $surfaceCount++ }
    if (Test-Path -LiteralPath $statusPath) { $surfaceCount++ }
    $surfaceCount += @($omadmPaths | Where-Object { Test-Path -LiteralPath $_ }).Count
    if ($targetTasks.Count -gt 0) { $surfaceCount++ }
    if ($currentEnrollmentRefs.Count -gt 0) { $surfaceCount++ }
    if ($surfaceCount -lt 2) { throw "Enrollment ID correlation is too weak ($surfaceCount surfaces); no changes allowed." }

    $sccmRecords = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
        Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'WMI_Bridge_SCCM_Server' } |
        Select-Object -ExpandProperty PSChildName)

    $evidence = [pscustomobject]@{
        CapturedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
        Mode = $Mode
        Identity = $state
        EnrollmentId = $id
        Event7016AlreadyEnrolledCount = $alreadyEnrolledEvents.Count
        AutoEnrollmentTask = [pscustomobject]@{
            Path = $autoTasks[0].TaskPath
            Name = $autoTasks[0].TaskName
            LastRunTime = $autoTaskInfo.LastRunTime
            LastTaskResult = $autoTaskHex
        }
        ExistingTargetRegistryPaths = $existingRegistryPaths
        TargetTaskCount = $targetTasks.Count
        CurrentEnrollmentIdReferences = $currentEnrollmentRefs
        Certificate = [pscustomobject]@{
            Thumbprint = $certificate.Thumbprint
            Subject = $certificate.Subject
            Issuer = $certificate.Issuer
            NotBefore = $certificate.NotBefore
            NotAfter = $certificate.NotAfter
        }
        ExternallyManaged = $externallyManaged
        CorrelatedSurfaceCount = $surfaceCount
        PreservedSccmEnrollmentIds = $sccmRecords
    }
    $evidence | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $evidencePath -Encoding UTF8
    $dsLines | Set-Content -LiteralPath (Join-Path $runRoot 'PreRepair-DsReg.txt') -Encoding UTF8
    Write-RepairLog "AUDIT ELIGIBLE: exact enrollment $id correlated across $surfaceCount surfaces; output=$runRoot"

    if ($Mode -eq 'Audit') { exit 10 }
    if (-not $ConfirmNoActiveIntuneRecord -or -not $ConfirmTargetedCleanup) {
        throw 'Remediation requires -ConfirmNoActiveIntuneRecord and -ConfirmTargetedCleanup.'
    }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne 'NT AUTHORITY\SYSTEM') {
        throw 'Remediation must run as Local SYSTEM, for example through Datto RMM.'
    }

    $nativeRegistry = [ordered]@{
        Enrollment = "HKLM\SOFTWARE\Microsoft\Enrollments\$id"
        Status = "HKLM\SOFTWARE\Microsoft\Enrollments\Status\$id"
        OmadmAccounts = "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts\$id"
        OmadmSessions = "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Sessions\$id"
        OmadmLogger = "HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Logger\$id"
    }
    foreach ($entry in $nativeRegistry.GetEnumerator()) {
        $psPath = 'HKLM:\' + $entry.Value.Substring(5)
        if (Test-Path -LiteralPath $psPath) { Export-RegistryKey $entry.Value $entry.Key }
    }
    foreach ($reference in $currentEnrollmentRefs) {
        Export-RegistryKey $reference.RegistryPath ("CurrentEnrollmentId-" + [guid]::NewGuid().ToString('N'))
    }
    foreach ($task in $targetTasks) {
        $safeName = $task.TaskName -replace '[^a-zA-Z0-9._-]', '_'
        Export-ScheduledTask -InputObject $task |
            Set-Content -LiteralPath (Join-Path $runRoot "Task-$safeName.xml") -Encoding UTF8
    }
    $certificate | Export-Certificate -FilePath (Join-Path $runRoot 'Expired-MDM-Certificate.cer') -Force | Out-Null

    foreach ($task in $targetTasks) { Unregister-ScheduledTask -InputObject $task -Confirm:$false }
    foreach ($path in $existingRegistryPaths) { Remove-Item -LiteralPath $path -Recurse -Force }
    foreach ($reference in $currentEnrollmentRefs) {
        Remove-ItemProperty -LiteralPath $reference.Path -Name CurrentEnrollmentId -Force
    }
    Remove-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint" -Force
    Write-RepairLog 'Removed only the approved GUID-scoped state and approved expired certificate; Hybrid Join, SCCM, and unrelated enrollments were preserved.'

    $attemptStarted = Get-Date
    $gp = Start-Process -FilePath "$env:SystemRoot\System32\gpupdate.exe" -ArgumentList '/target:computer', '/force' -Wait -PassThru -WindowStyle Hidden
    if ($gp.ExitCode -ne 0) { throw "Computer Group Policy refresh failed with exit code $($gp.ExitCode)." }
    Start-ScheduledTask -InputObject $autoTasks[0]
    Write-RepairLog 'Computer Group Policy refreshed and automatic MDM enrollment task started; no reboot requested.'

    $deadline = (Get-Date).AddSeconds($VerificationTimeoutSeconds)
    do {
        Start-Sleep -Seconds 15
        $newEnrollmentIds = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^[0-9A-Fa-f-]{36}$' -and $_.PSChildName -ine $id } |
            Select-Object -ExpandProperty PSChildName)
        $newMdmCertificates = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Thumbprint -ne $thumbprint -and $_.NotBefore -ge $attemptStarted.AddMinutes(-5) -and
                $_.NotAfter -gt (Get-Date) -and ($_.Issuer -match '(?i)Intune|Device Management|MDM' -or $_.Subject -match '(?i)Intune|Device Management|MDM')
            })
        $recentMdmEvents = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'
            StartTime = $attemptStarted
        } -ErrorAction SilentlyContinue)
        $successEvents = @($recentMdmEvents | Where-Object { $_.Id -eq 75 })
        if ($newEnrollmentIds.Count -gt 0 -and $newMdmCertificates.Count -gt 0 -and $successEvents.Count -gt 0) {
            Write-RepairLog "SUCCESS: new enrollment=$($newEnrollmentIds[0]); certificate=$($newMdmCertificates[0].Thumbprint); Event 75 present. Confirm the Intune cloud record before closing."
            exit 0
        }

        $aadEvents = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-AAD/Operational'
            StartTime = $attemptStarted
        } -ErrorAction SilentlyContinue)
        $mfaEvents = @($aadEvents | Where-Object { $_.Message -match '0xCAA2000C|interaction_required|AADSTS50076' })
        $interactionEvents = @($recentMdmEvents | Where-Object { $_.Message -match '0x8018002A|8018002A|2149056554' })
        if ($mfaEvents.Count -gt 0 -and $interactionEvents.Count -gt 0) {
            $mfaEvents | Select-Object TimeCreated, Id, Message |
                ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $runRoot 'MfaConditionalAccessEvidence.json') -Encoding UTF8
            Write-RepairLog 'MFA_CA_REQUIRED: 0x8018002A plus interaction_required/0xCAA2000C/AADSTS50076 detected. Do not repeat cleanup; use Entra sign-in correlation and an approved time-bounded remediation cohort.'
            exit 20
        }
    } while ((Get-Date) -lt $deadline)

    Write-RepairLog 'PENDING_OR_DIFFERENT_FAILURE: targeted cleanup completed but enrollment did not verify. Do not repeat cleanup; inspect Event 76, licensing, MDM scope, discovery, connectivity, and Conditional Access.'
    exit 40
}
catch {
    Write-RepairLog "ERROR: $($_.Exception.Message)"
    exit 30
}
