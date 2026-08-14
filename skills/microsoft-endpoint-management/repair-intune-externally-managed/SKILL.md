---
name: repair-intune-externally-managed
description: Audit and safely remediate Windows client devices where Intune GPO auto-enrollment is blocked by the existing root-level HKLM SOFTWARE Microsoft Enrollments ExternallyManaged DWORD being 1, commonly alongside task result 0x80180026. Use for Datto RMM detection and the proven minimal 1-to-0 registry correction. Do not use for Windows Server, missing values, broken Hybrid Entra identity, orphaned GUID-scoped MDM state, or healthy Intune enrollment.
---

# Repair Intune ExternallyManaged Block

Read [references/decision-model.md](references/decision-model.md) before remediation and [references/tenant-profile.md](references/tenant-profile.md) for every new tenant. Use `scripts/Repair-IntuneExternallyManaged.ps1` through Datto as Local SYSTEM.

## What it does

Audit the prerequisites for Intune automatic enrollment and, only when every safety gate passes, change the existing root-level `HKLM:\SOFTWARE\Microsoft\Enrollments\ExternallyManaged` DWORD from `1` to `0`. Back up the relevant registry branch and verify the exact change without deleting enrollment records or forcing a reboot.

## What it is used for

Use this for Windows 10 or Windows 11 clients with healthy Hybrid Entra identity where Group Policy auto-enrollment is blocked by an existing root-level `ExternallyManaged=1` value, often alongside task result `0x80180026`. Do not use it for Windows Server, missing values, failed device identity, or orphaned GUID-scoped MDM state.

## Infrastructure requirements

- Windows 10 or Windows 11 client endpoints with healthy Hybrid Microsoft Entra Join.
- Microsoft Entra ID and Microsoft Intune licensing and MDM user scope configured for the affected users or devices.
- An intended Intune automatic-enrollment Group Policy with `AutoEnrollMDM=1` applied to the target workstation scope.
- Datto RMM or another authorized mechanism capable of running PowerShell as Local SYSTEM.
- The verified Tenant ID supplied on every run.
- A tenant-specific protected location for audit logs and registry backups.
- Access to Intune and Windows event evidence to verify creation of the managed-device record, MDM certificate, Event ID 75, inventory, and compliance processing.
- An approved pilot group and change record before using `-ConfirmChange`.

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
- Route missing-core partial GUID state to `$repair-orphaned-intune-enrollment`; route Event 7016/task `0x8018000A` with a core enrollment still present to `$repair-stale-intune-enrollment`.
