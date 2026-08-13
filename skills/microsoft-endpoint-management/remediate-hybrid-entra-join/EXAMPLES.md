# Usage examples

Start by collecting endpoint evidence in audit mode:

```powershell
.\scripts\Get-HybridJoinEvidence.ps1 `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000'
```

Audit the exact Active Directory certificate correlation from a designated management host:

```powershell
.\scripts\Invoke-HybridJoinAdCleanup.ps1 `
  -Mode Audit `
  -EvidenceCsv '.\evidence\tenant-pilot.csv' `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -Server 'dc01.example.invalid' `
  -SearchBase 'OU=Workstations,DC=example,DC=invalid' `
  -OutputDirectory '.\output\CHG000000' `
  -ChangeTicket 'CHG000000'
```

Do not run remediation until the exact certificate match, backup, approval manifest, manifest hash, synchronization window, and pilot authorization described in `SKILL.md` are in place.
