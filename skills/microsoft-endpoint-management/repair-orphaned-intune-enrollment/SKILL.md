---
name: repair-orphaned-intune-enrollment
description: Diagnose and conservatively repair Windows Intune MDM enrollment failures where Hybrid Microsoft Entra identity is healthy but local enrollment state is incomplete or orphaned, such as missing core Enrollments records with surviving EnterpriseMgmt tasks, OMADM branches, an expired MDM certificate, and no Intune managed-device record. Use for Datto/SYSTEM audit and exact enrollment-ID cleanup. Do not use when DeviceAuthStatus is FAILED or the Entra device is disabled/deleted.
---

# Repair Orphaned Intune Enrollment

Keep this workflow separate from Hybrid Entra identity repair. Read [references/decision-model.md](references/decision-model.md) before modifying a device and [references/tenant-profile.md](references/tenant-profile.md) for every new tenant.

## Workflow

1. Confirm DomainJoined YES, AzureAdJoined YES, expected tenant, and DeviceAuthStatus SUCCESS.
2. Confirm automatic MDM policy and MDM discovery configuration.
3. Inventory all EnterpriseMgmt tasks, Enrollments registry roots, OMADM branches, MDM certificates, and MDM event logs.
4. Correlate one suspected enrollment GUID across these locations.
5. Confirm the cloud portal has no active Intune managed-device record, or obtain explicit approval for its disposition.
6. Identify partial state: core enrollment/status/provider keys absent while exact GUID-scoped tasks or OMADM state survives, with a failed/expired associated certificate.
7. Supply the target computer, tenant, orphaned enrollment GUID, and certificate thumbprint as mandatory parameters. Run audit mode first.
8. In remediation mode, run as Local SYSTEM; back up exact registry branches, task XML, certificate metadata, and dsregcmd state.
9. Remove only the confirmed GUID-scoped orphan and its confirmed expired certificate. Preserve SCCM/co-management and unrelated enrollment roots.
10. Trigger automatic MDM enrollment and verify a new enrollment GUID, valid certificate, Intune portal record, and Event ID 75.

## Guardrails

- Never run `dsregcmd /leave` when Hybrid identity is healthy.
- Never delete all `HKLM\SOFTWARE\Microsoft\Enrollments` content.
- Never delete all EnterpriseMgmt tasks or all MDM certificates.
- Preserve `WMI_Bridge_SCCM_Server` records unless a separate co-management plan explicitly authorizes changes.
- Do not assume every `EnrollmentType=1` root is stale.
- Do not repeat cleanup after a pending result; inspect Event ID 76, licensing, MDM scope, Conditional Access, and sign-in requirements.
- Never force a reboot.

## Cross-tenant use

Use `scripts/Repair-OrphanedIntuneEnrollment.ps1` as a parameterized low-freedom tool. Derive every identifier from current target-device and target-tenant evidence. Remediation also requires explicit confirmation that the tenant has no active Intune managed-device record for the target. Never reuse identifiers or conclusions from another tenant.
