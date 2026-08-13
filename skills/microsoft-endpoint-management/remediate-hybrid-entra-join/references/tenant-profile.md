# Tenant profile

Collect and verify these values before audit or remediation:

```text
Customer or tenant label
Expected Microsoft Entra Tenant ID
On-premises AD DNS domain
Computer OU search base
One writable DC to pin reads, writes, and verification
Entra Connect server, sync scope, and operational owner
Datto site or endpoint scope
Secure tenant-specific output directory
Change ticket and pilot ring
```

Run endpoint evidence with that tenant's `ExpectedTenantId`. Run central AD cleanup only against that tenant's AD forest/search base. Generate a new approval manifest and SHA-256 for that tenant. Never merge CSV data from separate tenants.
