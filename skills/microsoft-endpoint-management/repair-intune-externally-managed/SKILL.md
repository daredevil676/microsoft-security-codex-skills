---
name: repair-intune-externally-managed
description: Audit and safely remediate Windows client devices where Intune GPO auto-enrollment is blocked by the existing root-level HKLM SOFTWARE Microsoft Enrollments ExternallyManaged DWORD being 1, commonly alongside task result 0x80180026. Use for Datto RMM detection and the proven minimal 1-to-0 registry correction. Do not use for Windows Server, missing values, broken Hybrid Entra identity, orphaned GUID-scoped MDM state, or healthy Intune enrollment.
---

# Repair Intune ExternallyManaged Block

Read [references/decision-model.md](references/decision-model.md) before remediation and [references/tenant-profile.md](references/tenant-profile.md) for every new tenant. Use `scripts/Repair-IntuneExternallyManaged.ps1` through Datto as Local SYSTEM.

## Workflow

1. Confirm Windows 10/11 client; skip Windows Server.
2. Confirm expected tenant, DomainJoined YES, AzureAdJoined YES, and DeviceAuthStatus SUCCESS.
3. Confirm `AutoEnrollMDM=1` comes from policy.
4. Read only the root-level `HKLM:\SOFTWARE\Microsoft\Enrollments\ExternallyManaged` DWORD.
5. Classify missing as skip, `0` as already correct, `1` as candidate, and any other value as unknown/skip.
6. Audit first. Record the auto-enrollment task result; `0x80180026` strengthens correlation but do not manufacture it as a prerequisite when other evidence is confirmed.
7. In explicit remediation mode, export the Enrollments registry branch, change only the existing DWORD from `1` to `0`, and verify it.
8. Do not force a reboot. Allow the normal GPO enrollment mechanism and later normal sign-in/restart to continue enrollment.
9. Verify Intune portal creation, new MDM certificate, Event ID 75, inventory, primary user, and compliance processing.

## Tenant isolation

- Pass the target tenant's verified Tenant ID on every run.
- Create separate Datto components, output scopes, pilot groups, and change records per tenant.
- Never assume `ExternallyManaged=1` has the same cause in a new tenant; establish the complete gate set again.
- Do not carry registry exports or endpoint evidence between tenants.

## Guardrails

- Never create `ExternallyManaged` when it is absent.
- Never delete enrollment GUIDs, tasks, certificates, OMADM state, or SCCM records in this workflow.
- Never apply this to Windows Server.
- Never run `dsregcmd /leave`.
- Never treat local registry `EnrollmentType` numbers as Intune Graph `deviceEnrollmentType` enumeration values.
- Route failed Hybrid identity to `$remediate-hybrid-entra-join`.
- Route partial GUID-scoped MDM state to `$repair-orphaned-intune-enrollment`.
