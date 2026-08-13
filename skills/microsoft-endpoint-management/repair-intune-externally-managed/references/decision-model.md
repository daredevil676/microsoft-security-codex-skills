# Decision model

| State | Action |
|---|---|
| Windows client, Hybrid identity healthy, expected tenant, AutoEnrollMDM 1, ExternallyManaged 1 | Audit candidate; change only 1 to 0 after approval |
| ExternallyManaged 0 | Already correct; do nothing |
| ExternallyManaged absent | Do not create it; investigate another failure class |
| AutoEnrollMDM absent/not 1 | Do not create policy; investigate GPO scope/application |
| Windows Server | Skip |
| DeviceAuthStatus failed/deleted/disabled | Use Hybrid identity workflow |
| EnrollmentState 2, no MDM certificate, GUID-scoped partial state | Use orphaned-enrollment workflow |
| Healthy Intune record and certificate | Do nothing |

The earlier pilot pattern was `ExternallyManaged=1`, commonly `0x80180026`, then successful Intune enrollment after changing the existing value to `0` and allowing the Windows enrollment mechanism to continue.
