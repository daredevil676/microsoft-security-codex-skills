---
name: repair-orphaned-intune-enrollment
description: Diagnose and conservatively repair Windows Intune MDM enrollment failures where Hybrid Microsoft Entra identity is healthy but local enrollment state is incomplete or orphaned, such as missing core Enrollments records with surviving EnterpriseMgmt tasks, OMADM branches, an expired MDM certificate, and no Intune managed-device record. Use for Datto/SYSTEM audit and exact enrollment-ID cleanup. Do not use when DeviceAuthStatus is FAILED or the Entra device is disabled/deleted.
---

# Repair Orphaned Intune Enrollment

Keep this workflow separate from Hybrid Entra identity repair. Read [references/decision-model.md](references/decision-model.md) before modifying a device and [references/tenant-profile.md](references/tenant-profile.md) for every new tenant.

## What it does

Correlate one incomplete or orphaned local MDM enrollment across registry locations, EnterpriseMgmt scheduled tasks, OMADM state, certificates, and event evidence. After audit, cloud-record confirmation, backups, and explicit approval, remove only the confirmed enrollment GUID and its confirmed expired certificate, trigger automatic MDM enrollment, and verify creation of new healthy state.

## What it is used for

Use this when Hybrid Entra device identity is healthy but Intune enrollment is locally incomplete: core enrollment records are missing while matching GUID-scoped tasks or OMADM data survives, an associated MDM certificate is expired or invalid, and the tenant has no active Intune managed-device record for the target. Do not use it when `DeviceAuthStatus` is failed.

## Infrastructure requirements

- Hybrid Microsoft Entra joined Windows clients with `DeviceAuthStatus : SUCCESS`.
- Microsoft Entra ID and Microsoft Intune with valid licensing, MDM scope, discovery URLs, and automatic-enrollment policy.
- Datto RMM or another authorized mechanism capable of running PowerShell as Local SYSTEM.
- Intune administrative access to verify that no active managed-device record exists, or to approve its disposition.
- Exact target evidence: computer name, Tenant ID, orphaned enrollment GUID, and correlated expired or invalid MDM certificate thumbprint.
- Access to local Enrollments and OMADM registry branches, EnterpriseMgmt scheduled tasks, LocalMachine certificates, MDM event logs, and SCCM or co-management state where present.
- A protected tenant-specific location for registry exports, task XML, certificate metadata, and `dsregcmd` evidence.
- Approved change control and a pilot device before using remediation mode and both confirmation switches.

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
- If Event 7016 or the GPO task reports `2149056522` / `0x8018000A` while a core enrollment remains present, route to `$repair-stale-intune-enrollment` instead of treating it as the missing-core orphan pattern.
- Never force a reboot.

## Cross-tenant use

Use `scripts/Repair-OrphanedIntuneEnrollment.ps1` as a parameterized low-freedom tool. Derive every identifier from current target-device and target-tenant evidence. Remediation also requires explicit confirmation that the tenant has no active Intune managed-device record for the target. Never reuse identifiers or conclusions from another tenant.
