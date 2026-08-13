[CmdletBinding()]
param(
    [ValidateSet('Audit','Remediate')] [string]$Mode = 'Audit',
    [Parameter(Mandatory)] [guid]$ExpectedTenantId,
    [string]$ApprovalCsv,
    [string]$ApprovalSha256,
    [ValidateRange(60,1800)] [int]$VerificationTimeoutSeconds = 600,
    [string]$OutputDirectory = "$env:ProgramData\HybridJoinRemediation"
)

$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'; $log=Join-Path $OutputDirectory "Endpoint-Repair-$env:COMPUTERNAME-$stamp.log"
function Log([string]$m){$x="$(Get-Date -Format o) [$Mode] $m";Add-Content $log $x;Write-Host $x}
function Status {
    $lines=@(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>&1|%{$_.ToString()})
    $get={param($n) $z=$lines|?{$_ -match "^\s*$([regex]::Escape($n))\s*:\s*(.*?)\s*$"}|select -First 1;if($z -and $z -match "^\s*$([regex]::Escape($n))\s*:\s*(.*?)\s*$"){$Matches[1].Trim()}}
    [pscustomobject]@{DomainJoined=&$get 'DomainJoined';AzureAdJoined=&$get 'AzureAdJoined';DeviceId=&$get 'DeviceId';TenantId=&$get 'TenantId';DeviceAuthStatus=&$get 'DeviceAuthStatus'}
}
try {
    $s=Status; Log "Precheck: $($s|ConvertTo-Json -Compress)"
    $id=[guid]::Empty;$tid=[guid]::Empty
    $candidate=$s.DomainJoined -eq 'YES' -and $s.AzureAdJoined -eq 'YES' -and [guid]::TryParse($s.DeviceId,[ref]$id) -and [guid]::TryParse($s.TenantId,[ref]$tid) -and $tid -eq $ExpectedTenantId -and $s.DeviceAuthStatus -match '(?i)FAILED.*(disabled|deleted)|device is either disabled or deleted'
    if(-not $candidate){Log 'No action: current state did not meet every repair gate.';exit 0}
    if($Mode -eq 'Audit'){Log 'Candidate only; audit mode made no changes.';exit 10}
    if(-not $ApprovalCsv -or -not (Test-Path -LiteralPath $ApprovalCsv)){throw 'Approval CSV is required'}
    $actual=(Get-FileHash -LiteralPath $ApprovalCsv -Algorithm SHA256).Hash
    if($actual -ne $ApprovalSha256){throw 'Approval CSV hash mismatch'}
    $a=@(Import-Csv $ApprovalCsv|?{$_.ComputerName -ieq $env:COMPUTERNAME -and $_.ApprovedFailedDeviceId -eq $id.ToString() -and $_.ExpectedTenantId -eq $ExpectedTenantId.ToString()})
    if($a.Count -ne 1){throw "Expected exactly one matching approval; found $($a.Count)"}
    & "$env:SystemRoot\System32\dsregcmd.exe" /debug /leave 2>&1 | ForEach-Object { Log $_.ToString() }
    $task=Get-ScheduledTask -TaskPath '\Microsoft\Windows\Workplace Join\' -TaskName 'Automatic-Device-Join' -ErrorAction Stop
    Start-ScheduledTask -InputObject $task
    $deadline=(Get-Date).AddSeconds($VerificationTimeoutSeconds)
    do { Start-Sleep -Seconds 15; $post=Status; Log "Verification: $($post|ConvertTo-Json -Compress)"; if($post.DomainJoined -eq 'YES' -and $post.AzureAdJoined -eq 'YES' -and $post.TenantId -eq $ExpectedTenantId.ToString() -and $post.DeviceAuthStatus -match '(?i)^SUCCESS'){Log 'Repair verified successful; no reboot was requested.';exit 0} } while((Get-Date)-lt $deadline)
    Log 'Repair initiated but did not verify in the allowed window. No reboot or MDM cleanup was attempted.';exit 40
} catch {Log "ERROR: $($_.Exception.Message)";exit 30}
