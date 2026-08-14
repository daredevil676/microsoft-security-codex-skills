# Examples

## Datto RMM — broad estate remediation

Run `scripts/EntraDeviceRegistrationStaleMdmCleanup.ps1` as Local SYSTEM against a pilot device filter containing Windows workstations only.

The script is tenant-neutral: it discovers the current Entra tenant from the endpoint rather than embedding a Flexibles, Thermoformed, or other tenant ID. This permits one component to be used across multiple authorized tenants while retaining tenant-aware safety checks.

Healthy current-tenant enrollment with `EnrollmentState=1` is preserved. Stale cross-tenant or incomplete Microsoft MDM enrollment state is cleaned and automatic enrollment is retriggered without a forced reboot.

## Migrated device with old tenant enrollment

Example evidence:

```text
Current dsreg TenantId : <new tenant>
Stale enrollment TenantID : <previous tenant>
EnrollmentState : 2
DiscoveryServiceFullURL : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc
```

Expected action: remove that stale GUID's EnterpriseMgmt, OMADM, Enrollments/Status, correlated MDM certificate, and matching `CurrentEnrollmentId`; preserve Entra Join; refresh GPO; trigger MDM auto-enrollment.

## Healthy device encountered during estate-wide deployment

Example evidence:

```text
Current dsreg TenantId : <current tenant>
Enrollment TenantID : <current tenant>
EnrollmentState : 1
```

Expected action: report healthy and perform no MDM cleanup.

## Enrollment retry requires MFA

Example retry evidence:

```text
0x8018002A
0xCAA2000C
interaction_required
AADSTS50076
```

Expected action: stop cleanup. The stale local state has already been addressed; the enrollment attempt now requires user authentication under the organization's existing Entra policy.

## Failed Entra device identity

Example:

```text
AzureAdJoined : YES
DomainJoined : YES
DeviceAuthStatus : FAILED. Device is either disabled or deleted
```

Expected action: do not claim that MDM cleanup repairs the Entra device identity. Use the Hybrid Entra Join remediation workflow after confirming the cloud/AD identity problem.
