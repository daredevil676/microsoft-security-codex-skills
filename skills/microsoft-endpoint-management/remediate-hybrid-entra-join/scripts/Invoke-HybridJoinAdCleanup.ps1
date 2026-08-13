[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [ValidateSet('Audit','Remediate')]
    [string]$Mode = 'Audit',
    [Parameter(Mandatory)] [string]$EvidenceCsv,
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [Parameter(Mandatory)] [string]$Server,
    [Parameter(Mandatory)] [string]$OutputDirectory,
    [string]$SearchBase,
    [string]$ChangeTicket,
    [switch]$ConfirmExactCertificateRemoval
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -ErrorAction Stop
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$auditPath = Join-Path $OutputDirectory "AD-Cleanup-Audit-$stamp.csv"
$backupPath = Join-Path $OutputDirectory "AD-Certificate-Backup-$stamp.csv"
$approvalPath = Join-Path $OutputDirectory "Endpoint-Approval-$stamp.csv"
$logPath = Join-Path $OutputDirectory "AD-Cleanup-$stamp.log"

function Log([string]$m) { $x="$(Get-Date -Format o) [$Mode] $m"; Add-Content $logPath $x; Write-Host $x }
function ConvertTo-LdapFilterValue([string]$Value) {
    $Value.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29').Replace([char]0,'\00')
}
function Get-CertInfo([byte[]]$Raw) {
    try {
        $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Raw)
        $cn = $null
        if ($c.Subject -match '(?i)(?:^|,\s*)CN=([0-9a-f-]{36})(?:,|$)') { $cn = $Matches[1].ToLowerInvariant() }
        [pscustomobject]@{ Valid=$true; CN=$cn; Subject=$c.Subject; Thumbprint=$c.Thumbprint }
    } catch { [pscustomobject]@{ Valid=$false; CN=$null; Subject=$null; Thumbprint=$null } }
}

if ($Mode -eq 'Remediate' -and (-not $ConfirmExactCertificateRemoval -or [string]::IsNullOrWhiteSpace($ChangeTicket))) {
    throw 'Remediate requires -ConfirmExactCertificateRemoval and a non-empty -ChangeTicket.'
}

$rows = @(Import-Csv -LiteralPath $EvidenceCsv)
$audit = [System.Collections.Generic.List[object]]::new()
$backup = [System.Collections.Generic.List[object]]::new()
$approvals = [System.Collections.Generic.List[object]]::new()

foreach ($r in $rows) {
    $decision = 'SKIP_EVIDENCE_FAILED_CLOSED'; $changed = $false; $detail = ''
    $device = [guid]::Empty; $tenant = [guid]::Empty
    $validDevice = [guid]::TryParse($r.DeviceId, [ref]$device)
    $validTenant = [guid]::TryParse($r.TenantId, [ref]$tenant)
    $safeEvidence = $r.DomainJoined -eq 'YES' -and $r.AzureAdJoined -eq 'YES' -and
        $r.Classification -eq 'CANDIDATE_FAILED_DELETED' -and $r.DeviceAuthStatus -match '(?i)(disabled|deleted)' -and
        $validDevice -and $validTenant -and $tenant -eq $ExpectedTenantId
    try {
        if (-not $safeEvidence) { throw 'Evidence did not meet all gates' }
        $ldapName = ConvertTo-LdapFilterValue $r.ComputerName
        $params = @{ LDAPFilter="(&(objectCategory=computer)(name=$ldapName))"; Properties='userCertificate','DistinguishedName'; Server=$Server; ErrorAction='Stop' }
        if ($SearchBase) { $params.SearchBase = $SearchBase }
        $found = @(Get-ADComputer @params)
        if ($found.Count -ne 1) { throw "Expected exactly one AD computer in scope; found $($found.Count)" }
        $ad = $found[0]
        $matches = @()
        foreach ($raw in @($ad.userCertificate)) {
            $ci = Get-CertInfo $raw
            if ($ci.Valid -and $ci.CN -eq $device.ToString()) { $matches += [pscustomobject]@{ Raw=$raw; Info=$ci } }
        }
        if ($matches.Count -ne 1) { throw "Expected exactly one certificate CN match; found $($matches.Count)" }
        $m = $matches[0]
        $decision = if ($Mode -eq 'Audit') { 'WOULD_REMOVE_EXACT_MATCH' } else { 'APPROVED_FOR_REMOVAL' }
        $backup.Add([pscustomobject]@{ ComputerName=$r.ComputerName; DistinguishedName=$ad.DistinguishedName; DeviceId=$device; Thumbprint=$m.Info.Thumbprint; CertificateBase64=[Convert]::ToBase64String($m.Raw); Server=$Server; ChangeTicket=$ChangeTicket })
        if ($Mode -eq 'Remediate') {
            $target = "$($ad.DistinguishedName) certificate $($m.Info.Thumbprint)"
            if ($PSCmdlet.ShouldProcess($target, 'Remove exact userCertificate value')) {
                Set-ADComputer -Identity $ad.DistinguishedName -Remove @{userCertificate=[byte[]]$m.Raw} -Server $Server -ErrorAction Stop
                $verify = Get-ADComputer -Identity $ad.DistinguishedName -Properties userCertificate -Server $Server
                $remaining = @($verify.userCertificate | Where-Object { (Get-CertInfo $_).CN -eq $device.ToString() })
                if ($remaining.Count -ne 0) { throw 'Post-change verification found the matching value still present' }
                $changed = $true; $decision = 'REMOVED_VERIFIED'
                $approvals.Add([pscustomobject]@{ ComputerName=$r.ComputerName; ApprovedFailedDeviceId=$device.ToString(); ExpectedTenantId=$ExpectedTenantId.ToString(); ADChangeTimeUtc=(Get-Date).ToUniversalTime().ToString('o'); ChangeTicket=$ChangeTicket })
            } else { $decision = 'WHATIF_OR_DECLINED' }
        }
    } catch { $detail = $_.Exception.Message }
    $audit.Add([pscustomobject]@{ ComputerName=$r.ComputerName; DeviceId=$r.DeviceId; Decision=$decision; Changed=$changed; Detail=$detail })
    Log "$($r.ComputerName): $decision $detail"
}

$audit | Export-Csv $auditPath -NoTypeInformation -Encoding UTF8
$backup | Export-Csv $backupPath -NoTypeInformation -Encoding UTF8
$approvals | Export-Csv $approvalPath -NoTypeInformation -Encoding UTF8
if (Test-Path $approvalPath) { (Get-FileHash $approvalPath -Algorithm SHA256).Hash | Set-Content "$approvalPath.sha256" }
Log "Completed. Audit=$auditPath Backup=$backupPath Approval=$approvalPath"
