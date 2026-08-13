# Tenant profile

Record and verify:

```text
Customer or tenant label
Expected Microsoft Entra Tenant ID
Datto site and Windows client scope
Intune MDM user scope and licensing owner
Auto-enrollment GPO name and intended workstation OUs
Whether ConfigMgr or co-management is intentional
Pilot device list and change ticket
Tenant-specific log and backup location
```

Run audit mode first across the tenant. Only `AutoEnrollMDM=1`, healthy Hybrid identity, matching Tenant ID, and an existing root-level `ExternallyManaged=1` may become candidates. Missing values and Windows Server always remain untouched.
