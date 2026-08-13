# Usage examples

Supply identifiers derived from current, correlated evidence. Audit mode is the default:

```powershell
.\scripts\Repair-OrphanedIntuneEnrollment.ps1 `
  -ExpectedComputerName 'PC-EXAMPLE-01' `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -OrphanedEnrollmentId '11111111-1111-1111-1111-111111111111' `
  -ExpiredCertificateThumbprint '0000000000000000000000000000000000000000'
```

Remediation requires all gates in `SKILL.md`, explicit confirmation that no active Intune record exists, exact-target confirmation, and an approved change:

```powershell
.\scripts\Repair-OrphanedIntuneEnrollment.ps1 `
  -Mode Remediate `
  -ExpectedComputerName 'PC-EXAMPLE-01' `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -OrphanedEnrollmentId '11111111-1111-1111-1111-111111111111' `
  -ExpiredCertificateThumbprint '0000000000000000000000000000000000000000' `
  -ConfirmNoActiveIntuneRecord `
  -ConfirmTargetedCleanup
```

The values above are placeholders. Never reuse identifiers from another tenant or device.
