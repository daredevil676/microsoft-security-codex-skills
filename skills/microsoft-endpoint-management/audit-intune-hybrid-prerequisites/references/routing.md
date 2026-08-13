# Routing

| Classification | Required next evidence | Route |
|---|---|---|
| `HYBRID_IDENTITY_FAILED_DISABLED_DELETED` | Confirm Entra object state and exact DeviceId-to-AD-certificate CN match | `$remediate-hybrid-entra-join` |
| `EXTERNALLY_MANAGED_BLOCKER` | Confirm Windows client, AutoEnrollMDM 1, existing root value 1, and tenant policy intent | `$repair-intune-externally-managed` |
| `POSSIBLE_ORPHANED_MDM` | Confirm no active Intune record and correlate one GUID across tasks/OMADM/registry/certificate/events | `$repair-orphaned-intune-enrollment` |
| `HEALTHY_HYBRID_REVIEW_INTUNE` | Check Intune portal record, last check-in, certificate validity, Event 75/76 and policy | No automatic repair selection |
| `TENANT_MISMATCH`, `NOT_HYBRID`, `WINDOWS_SERVER`, `MANUAL_REVIEW` | Correct scope or investigate manually | No remediation |

Endpoint evidence cannot by itself prove Intune cloud-record absence or safely identify an AD certificate for deletion.
