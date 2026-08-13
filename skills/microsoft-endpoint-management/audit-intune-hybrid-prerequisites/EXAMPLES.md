# Usage examples

Run from an elevated PowerShell session or as Local SYSTEM through the approved RMM component.

```powershell
.\scripts\Get-IntuneHybridPrerequisites.ps1 `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -CustomerLabel 'Example-Customer'
```

Use a tenant-specific output directory when collecting a wider pilot:

```powershell
.\scripts\Get-IntuneHybridPrerequisites.ps1 `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -CustomerLabel 'Example-Customer' `
  -OutputDirectory 'C:\ProgramData\IntuneAudit\Example-Customer'
```

Do not use `-IncludeUserIdentifiers` unless collection and storage of those identifiers is explicitly approved.
