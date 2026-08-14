---
name: repair-stale-intune-enrollment
description: Detect and conservatively repair a stale or inconsistent local Windows Intune MDM enrollment when Hybrid Microsoft Entra identity is healthy and MDM GPO Event 7016 reports 2149056522 or 0x8018000A (already enrolled). Correlate one enrollment ID across Enrollments, OMADM, EnterpriseMgmt tasks, CurrentEnrollmentId, and an expired MDM certificate; back up and remove only that confirmed state; retry enrollment; then route 0x8018002A with 0xCAA2000C or AADSTS50076 to a scoped Conditional Access/MFA remediation cohort. Use for authorized Datto RMM or Local SYSTEM work. Do not use for failed Hybrid identity, healthy Intune enrollment, ExternallyManaged=1, Windows Server, ambiguous IDs, or broad cleanup.
---

# Repair Stale Intune Enrollment

Keep Hybrid identity, local MDM state, and Conditional Access as separate layers. Start with `$audit-intune-hybrid-prerequisites`. Read [references/decision-model.md](references/decision-model.md) before changing a device and [references/conditional-access.md](references/conditional-access.md) if the retry requires interaction.

## Required gates

1. Confirm a supported Windows client with `DomainJoined : YES`, `AzureAdJoined : YES`, `DeviceAuthStatus : SUCCESS`, the expected tenant, and the expected computer name.
2. Confirm automatic MDM enrollment policy is enabled and MDM discovery is appropriate for the target tenant.
3. Confirm Event 7016 or the automatic-enrollment task reports decimal `2149056522` or hexadecimal `0x8018000A` after an enrollment attempt.
4. Confirm the device is not currently healthy in Intune. Obtain explicit tenant-side confirmation that no active managed-device record must be preserved.
5. Inventory every Enrollments root, `CurrentEnrollmentId`, OMADM Accounts/Sessions/Logger branch, EnterpriseMgmt task, LocalMachine MDM certificate, and root-level `ExternallyManaged` value.
6. Correlate exactly one stale enrollment ID across at least two GUID-scoped local surfaces. Require an explicitly supplied expired MDM certificate thumbprint before deleting a certificate.
7. Stop when evidence is missing, contradictory, or identifies multiple candidates. Route `ExternallyManaged=1` to `$repair-intune-externally-managed`; route failed Hybrid identity to `$remediate-hybrid-entra-join`.
8. Run audit mode first, retain the evidence bundle, approve the exact enrollment ID and thumbprint, and pilot one device before remediation.

## Remediation

Use [scripts/Repair-StaleIntuneEnrollment.ps1](scripts/Repair-StaleIntuneEnrollment.ps1) as Local SYSTEM. Supply identifiers collected from the current device and tenant. Remediation requires both confirmation switches.

The script exports exact registry branches and task XML, records certificate metadata and pre-change `dsregcmd`, removes only the approved GUID-scoped Enrollments/Status/OMADM/tasks plus the matching `CurrentEnrollmentId` reference, and removes only the approved expired certificate. It preserves unrelated enrollment roots, SCCM/co-management records, Hybrid Join, and valid certificates.

After cleanup, run computer Group Policy refresh and start the automatic MDM enrollment task. Do not force a reboot. Validate a new enrollment ID, a valid MDM certificate, Event 75, and the tenant-side Intune record.

## Interpret the retry

- Treat verified Event 75 plus new local and cloud state as success.
- Treat `0x8018002A` with AAD Operational `0xCAA2000C`, `interaction_required`, or `AADSTS50076` as a new MFA/Conditional Access stage. Do not repeat cleanup.
- Use Entra sign-in logs and the recorded correlation ID to identify the enforcing policy. Use a named, approved, time-bounded remediation cohort scoped only to the enrollment flow and affected population. Never disable MFA broadly or represent a silent SYSTEM process as capable of satisfying MFA.
- Treat other Event 76 results as a new diagnosis covering licensing, MDM user scope, discovery, policy, connectivity, and tenant configuration.

## Datto/RMM controls

- Run audit broadly but remediation only against an approved cohort with tenant-specific parameters.
- Execute locally as SYSTEM; do not fan out to other endpoints, domain controllers, Entra, or Intune from the endpoint script.
- Use a unique output directory and change record for every tenant and run. Protect logs and backups as sensitive operational data.
- Use Datto component variables for expected computer, tenant, enrollment ID, and certificate thumbprint. Never embed values captured from one machine.
- Map exit codes: `0` success, `10` audit eligible, `20` MFA/CA interaction required, `30` safety gate/error, `40` retry pending or different failure.

## Prohibited actions

- Never run `dsregcmd /leave`, unjoin the domain, force a reboot, or delete an Entra device as part of this workflow.
- Never delete all Enrollments, OMADM, EnterpriseMgmt, or certificate state.
- Never reuse a hard-coded enrollment GUID, certificate thumbprint, tenant ID, device ID, or conclusion across devices or tenants.
- Never remove SCCM/co-management state unless a separate approved workflow explicitly targets it.
- Never apply cleanup to a healthy enrolled device or while an active Intune record remains unresolved.

## Rollback and records

Preserve the output bundle until the change is validated. Registry exports and task XML support targeted restoration; certificate export records the public certificate only and does not restore a deleted private key. If remediation fails, stop and use the backups under change control rather than repeating cleanup. Record the old and new enrollment IDs, old thumbprint, event evidence, correlation IDs, exit code, and validation result without publishing customer data.
