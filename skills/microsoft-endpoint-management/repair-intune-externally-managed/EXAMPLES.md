# Usage examples

Audit first. With no confirmation switch, the script makes no registry change:

```powershell
.\scripts\Repair-IntuneExternallyManaged.ps1 `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000'
```

After reviewing the audit result and obtaining change approval, the same script requires an explicit switch to perform the narrowly scoped correction:

```powershell
.\scripts\Repair-IntuneExternallyManaged.ps1 `
  -ExpectedTenantId '00000000-0000-0000-0000-000000000000' `
  -ConfirmChange
```

Never use this workflow when Hybrid Entra device authentication is unhealthy or the `ExternallyManaged` value is missing.
