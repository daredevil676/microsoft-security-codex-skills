[CmdletBinding()]
param(
    [ValidateSet('Audit','Remediate')]
    [string]$Mode = 'Audit',
    [Parameter(Mandatory)]
    [guid]$ExpectedTenantId,
    [string]$OutputDirectory = "$env:ProgramData\HybridJoinRemediation"
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$log = Join-Path $OutputDirectory "HybridJoin-Evidence-$env:COMPUTERNAME-$stamp.log"
$csv = Join-Path $OutputDirectory "HybridJoin-Evidence-$env:COMPUTERNAME-$stamp.csv"

function Write-Log([string]$Message) {
    $line = "$(Get-Date -Format o) [$Mode] $Message"
    Add-Content -LiteralPath $log -Value $line
    Write-Host $line
}

function Get-DsRegValue([string[]]$Lines, [string]$Name) {
    $match = $Lines | Where-Object { $_ -match "^\s*$([regex]::Escape($Name))\s*:\s*(.*?)\s*$" } | Select-Object -First 1
    if ($match -and $match -match "^\s*$([regex]::Escape($Name))\s*:\s*(.*?)\s*$") { return $Matches[1].Trim() }
    return $null
}

try {
    $raw = @(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1 | ForEach-Object { $_.ToString() })
    $exit = $LASTEXITCODE
    $deviceIdText = Get-DsRegValue $raw 'DeviceId'
    $tenantIdText = Get-DsRegValue $raw 'TenantId'
    $authStatus = Get-DsRegValue $raw 'DeviceAuthStatus'
    $azureJoined = Get-DsRegValue $raw 'AzureAdJoined'
    $domainJoined = Get-DsRegValue $raw 'DomainJoined'
    $domainName = Get-DsRegValue $raw 'DomainName'

    $deviceGuid = [guid]::Empty
    $tenantGuid = [guid]::Empty
    $validDeviceId = [guid]::TryParse($deviceIdText, [ref]$deviceGuid)
    $validTenantId = [guid]::TryParse($tenantIdText, [ref]$tenantGuid)
    $failedDeleted = $authStatus -match '(?i)FAILED.*(disabled|deleted)|device is either disabled or deleted'

    $classification = 'UNKNOWN_NO_ACTION'
    if ($domainJoined -ne 'YES') { $classification = 'SKIP_NOT_DOMAIN_JOINED' }
    elseif (-not $validTenantId -or $tenantGuid -ne $ExpectedTenantId) { $classification = 'SKIP_TENANT_MISMATCH' }
    elseif ($azureJoined -eq 'YES' -and $authStatus -match '(?i)^SUCCESS') { $classification = 'HEALTHY_NO_ACTION' }
    elseif ($azureJoined -eq 'YES' -and $validDeviceId -and $failedDeleted) { $classification = 'CANDIDATE_FAILED_DELETED' }

    $record = [pscustomobject]@{
        EvidenceTimeUtc = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName = $env:COMPUTERNAME
        DomainName = $domainName
        DomainJoined = $domainJoined
        AzureAdJoined = $azureJoined
        DeviceId = if ($validDeviceId) { $deviceGuid.ToString() } else { $deviceIdText }
        TenantId = if ($validTenantId) { $tenantGuid.ToString() } else { $tenantIdText }
        DeviceAuthStatus = $authStatus
        Classification = $classification
        DsRegExitCode = $exit
        Mode = $Mode
        Changed = $false
    }
    $record | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    Write-Log "Classification=$classification; DeviceId=$deviceIdText; no changes made."
    Write-Host "DATTO_RESULT=$($record | ConvertTo-Json -Compress)"

    if ($Mode -eq 'Remediate') {
        throw 'This component is deliberately evidence-only. Use Invoke-HybridJoinEndpointRepair.ps1 for approved remediation.'
    }
    if ($classification -eq 'CANDIDATE_FAILED_DELETED') { exit 10 }
    if ($classification -eq 'HEALTHY_NO_ACTION') { exit 0 }
    exit 20
}
catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 30
}
