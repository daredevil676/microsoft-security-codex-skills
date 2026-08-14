# Routing

| Classification | Required next evidence | Route |
|---|---|---|
| `HYBRID_IDENTITY_FAILED_DISABLED_DELETED` | Confirm Entra object state and exact DeviceId-to-AD-certificate CN match | `$remediate-hybrid-entra-join` |
| `EXTERNALLY_MANAGED_BLOCKER` | Confirm Windows client, AutoEnrollMDM 1, existing root value 1, and tenant policy intent | `$repair-intune-externally-managed` |
| `STALE_MDM_ALREADY_ENROLLED` | Confirm Event 7016/task `0x8018000A`, no active Intune record to preserve, one correlated local enrollment ID, and an expired target certificate | `$repair-stale-intune-enrollment` |
| `POSSIBLE_ORPHANED_MDM` | Confirm no active Intune record and correlate one GUID across tasks/OMADM/registry/certificate/events | `$repair-orphaned-intune-enrollment` |
| `HEALTHY_HYBRID_REVIEW_INTUNE` | Check Intune portal record, last check-in, certificate validity, Event 75/76 and policy | No automatic repair selection |
| `TENANT_MISMATCH`, `NOT_HYBRID`, `WINDOWS_SERVER`, `MANUAL_REVIEW` | Correct scope or investigate manually | No remediation |

`STALE_MDM_ALREADY_ENROLLED` means the error pattern was detected; it does not authorize cleanup. The remediation skill must still prove one exact enrollment ID across local surfaces and require the current device's expired certificate thumbprint.

Endpoint evidence cannot by itself prove Intune cloud-record absence or safely identify an AD or MDM certificate for deletion.
