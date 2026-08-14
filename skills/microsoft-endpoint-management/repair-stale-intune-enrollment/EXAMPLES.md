# Usage examples

Use identifiers collected from the current endpoint and tenant. Audit is the default:

```powershell
.\scripts\Repair-StaleIntuneEnrollment.ps1 `
  -ExpectedComputerName 'PC-EXAMPLE-01' `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -EnrollmentId '11111111-1111-1111-1111-111111111111' `
  -ExpiredCertificateThumbprint '0000000000000000000000000000000000000000'
```

After reviewing the audit bundle and confirming no active Intune record must be preserved, run the approved pilot as Local SYSTEM:

```powershell
.\scripts\Repair-StaleIntuneEnrollment.ps1 `
  -Mode Remediate `
  -ExpectedComputerName 'PC-EXAMPLE-01' `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -EnrollmentId '11111111-1111-1111-1111-111111111111' `
  -ExpiredCertificateThumbprint '0000000000000000000000000000000000000000' `
  -ConfirmNoActiveIntuneRecord `
  -ConfirmTargetedCleanup
```

These values are placeholders. Never reuse enrollment IDs, certificate thumbprints, tenant IDs, device identifiers, backups, or approvals from another endpoint or tenant.
