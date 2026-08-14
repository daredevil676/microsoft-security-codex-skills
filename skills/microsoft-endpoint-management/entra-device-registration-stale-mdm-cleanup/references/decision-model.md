# Decision model

Use this decision model before destructive MDM cleanup.

| Evidence | Classification | Action |
|---|---|---|
| Windows `ProductType != 1` | Server/DC | Stop; broad endpoint remediation is not applicable. |
| `DomainJoined != YES` | Outside intended Hybrid workflow | Stop and diagnose separately. |
| Current Entra tenant cannot be determined | Insufficient identity evidence | Stop before destructive cleanup. |
| MDM enrollment tenant matches current Entra tenant and `EnrollmentState=1` | Healthy current enrollment | Preserve it. |
| MDM enrollment has a different `AADTenantID` than current `dsregcmd` tenant | Cross-tenant stale enrollment | Eligible for GUID-scoped cleanup. |
| Microsoft MDM discovery URL exists and `EnrollmentState != 1` | Incomplete/stale enrollment | Eligible for GUID-scoped cleanup. |
| `ExternallyManaged=1` at Enrollments root | Known local enrollment blocker | Set root value to `0`; preserve unrelated enrollment roots. |
| Expired Microsoft Intune/Device Management MDM certificate | Unusable stale certificate | Remove after backup/evidence capture. |
| Valid MDM certificate correlated through a stale OMADM account | Part of stale enrollment | Remove with that exact stale enrollment. |
| Valid MDM certificate not correlated to stale state | Potential active state | Preserve. |
| `DeviceAuthStatus=FAILED` because device is disabled/deleted | Entra identity problem | MDM cleanup does not repair it; route to Hybrid Entra Join repair. |
| Retry returns `0x8018002A` + `0xCAA2000C` / `AADSTS50076` | Authentication/MFA stage | Stop cleanup; user/PRT/CA authentication path must complete. |

## Why GUID-scoped cleanup matters

`HKLM\SOFTWARE\Microsoft\Enrollments` contains multiple Windows enrollment/provider records that are not interchangeable. The presence of many GUIDs is not itself evidence that they are stale Intune enrollments. Only roots containing evidence such as an MDM discovery URL, UPN, or AAD tenant association should enter the MDM candidate set.

Similarly, EnterpriseMgmt tasks and OMADM state should be removed only when their GUID correlates with a stale MDM enrollment selected by the decision model.

## Rollback posture

The script exports relevant registry trees before remediation and records pre/post `dsregcmd` state. Registry exports can assist targeted rollback, but deleting a certificate with a private key is not equivalent to exporting/restoring the private key. The primary recovery path is a successful supported Intune re-enrollment, not indiscriminate restoration of stale MDM state.
