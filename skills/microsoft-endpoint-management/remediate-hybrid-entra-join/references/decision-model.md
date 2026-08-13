# Decision model

| Evidence | Classification | Action |
|---|---|---|
| DomainJoined YES, AzureAdJoined YES, DeviceAuthStatus SUCCESS | Healthy Hybrid identity | Do not modify Hybrid Join |
| DomainJoined YES, AzureAdJoined YES, DeviceAuthStatus explicitly failed because disabled/deleted | Candidate | Correlate current DeviceId to AD certificate CN |
| Exact certificate CN match count is one | Eligible after audit and approval | Remove only that binary value centrally |
| Match count zero or more than one | Ambiguous | Stop for manual investigation |
| Tenant mismatch, invalid GUID, missing output, or other failure text | Unknown | Fail closed |

AD cleanup alone does not reset the endpoint's existing identity. Endpoint repair must occur only after the central correlation/change and synchronization stage.
