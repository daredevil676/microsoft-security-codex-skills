# Decision model

| Evidence | Classification | Action |
|---|---|---|
| DeviceAuthStatus FAILED because disabled/deleted | Hybrid identity failure | Route to `$remediate-hybrid-entra-join` |
| DeviceAuthStatus SUCCESS plus active healthy Intune record | Healthy | No action |
| Event 7016/task `0x8018000A` with a core enrollment still present | Stale already-enrolled pattern | Route to `$repair-stale-intune-enrollment` |
| DeviceAuthStatus SUCCESS, no Intune record, exact GUID has missing core enrollment but surviving tasks/OMADM state | Orphan candidate | Audit and back up exact components |
| Expired MDM certificate and renewal/task failures correlate to the same partial state | Strong candidate | Targeted cleanup after approval |
| Multiple plausible GUIDs or active cloud record cannot be reconciled | Ambiguous | Stop for manual investigation |

Task Scheduler completion only proves the task ran. Use MDM Event ID 75 for successful auto-enrollment and Event ID 76 for failure details.
