# Decision model

| Evidence | Classification | Action |
|---|---|---|
| Windows Server or not Hybrid joined | Out of scope | Stop |
| `DeviceAuthStatus FAILED` | Hybrid identity failure | Route to `$remediate-hybrid-entra-join` |
| Root `ExternallyManaged=1`, commonly with `0x80180026` | External-management blocker | Route to `$repair-intune-externally-managed` |
| Active healthy Intune record, valid MDM certificate, and coherent local state | Healthy | No cleanup |
| `0x8018000A`, no active cloud record, one ID correlated across two or more stale local surfaces, and an explicitly approved expired certificate | Eligible candidate | Audit, back up, approve, and target only that ID |
| Multiple candidate IDs, unexpired target certificate, unresolved cloud record, or conflicting tenant evidence | Ambiguous | Stop for manual review |
| Retry creates Event 75, a new ID, valid certificate, and cloud record | Re-enrolled | Validate and close |
| Retry returns `0x8018002A` plus `0xCAA2000C`, `interaction_required`, or `AADSTS50076` | MFA/CA interaction required | Do not clean again; follow Conditional Access guidance |
| Retry returns another failure | New failure class | Diagnose licensing, MDM scope, discovery, policy, connectivity, and events |

## Correlation rules

Count only exact GUID matches in these surfaces:

- `HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}` and its matching Status root.
- `HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts|Sessions|Logger\{GUID}`.
- `\Microsoft\Windows\EnterpriseMgmt\{GUID}\` scheduled tasks.
- `CurrentEnrollmentId` values equal to `{GUID}` under EnterpriseResourceManager tracked branches.

Do not infer an enrollment ID from timestamps alone. Do not interpret local registry `EnrollmentType` with the Microsoft Graph `deviceEnrollmentType` enumeration. Treat `WMI_Bridge_SCCM_Server` as SCCM/co-management evidence to preserve, not as stale Intune proof.

Require exact current-device evidence. A GUID, thumbprint, tenant ID, or device name shown in documentation or prior logs is never an operational value.
