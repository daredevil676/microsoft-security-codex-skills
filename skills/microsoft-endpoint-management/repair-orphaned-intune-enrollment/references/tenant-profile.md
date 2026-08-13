# Tenant and device profile

Record these values from current evidence:

```text
Customer or tenant label
Expected Microsoft Entra Tenant ID
Expected computer name
Current Entra DeviceId and DeviceAuthStatus
Intune managed-device record status and last check-in
Exact orphaned local enrollment GUID
Exact correlated expired/invalid MDM certificate thumbprint
AutoEnrollMDM and credential policy
SCCM or co-management record status
Change ticket and pilot scope
```

Do not infer the enrollment GUID from task names alone. Correlate it across EnterpriseMgmt, Enrollments, OMADM, certificates, and events. Do not use a certificate merely because it is old; require target-specific correlation and failed/expired state.
