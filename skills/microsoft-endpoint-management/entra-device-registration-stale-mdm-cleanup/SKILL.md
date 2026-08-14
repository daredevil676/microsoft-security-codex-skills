---
name: entra-device-registration-stale-mdm-cleanup
description: Detect and clean stale Windows MDM/Intune enrollment state on migrated Hybrid Microsoft Entra joined Windows clients while preserving healthy current-tenant enrollment and Entra device registration. Use for authorized Datto RMM or Local SYSTEM remediation across mixed healthy and affected endpoints. The workflow dynamically detects the current Entra tenant, preserves current-tenant EnrollmentState=1 records, removes cross-tenant or incomplete EnrollmentState!=1 MDM records and their correlated OMADM/EnterpriseMgmt state, clears matching CurrentEnrollmentId, removes correlated stale or expired Microsoft MDM certificates, refreshes computer Group Policy, and triggers MDM auto-enrollment without forcing a reboot or running dsregcmd /leave.
---

# Entra device registration stale MDM cleanup skill

Use this skill for Windows endpoints that have been migrated between Microsoft 365 / Entra / Intune tenants or otherwise retain stale local MDM enrollment state that can block a clean Intune enrollment.

The goal is to repair **local MDM state while preserving the device's Entra and Active Directory identity**.

## Core behaviour

The workflow:

1. Confirms the device is AD domain joined and inspects `dsregcmd /status`.
2. Reads the current Entra tenant dynamically from `dsregcmd`; no tenant ID is hard-coded.
3. Verifies the automatic MDM enrollment GPO values where present.
4. Ensures root-level `HKLM\SOFTWARE\Microsoft\Enrollments\ExternallyManaged` is `0`.
5. Backs up Enrollments, OMADM, and OnlineManagement registry state before destructive cleanup.
6. Discovers actual Microsoft MDM enrollment records rather than deleting every GUID under `Enrollments`.
7. Preserves a healthy current-tenant enrollment where `EnrollmentState = 1`.
8. Treats an enrollment as stale when it belongs to another tenant or has an incomplete/non-healthy state (`EnrollmentState != 1`).
9. Removes only the stale enrollment's matching EnterpriseMgmt scheduled tasks and GUID-scoped registry state.
10. Clears `CurrentEnrollmentId` only when it references a removed enrollment.
11. Removes the directly correlated MDM certificate when it can be identified safely.
12. Removes expired Microsoft Intune / Device Management MDM certificates while preserving valid certificates.
13. Removes legacy `OnlineManagement` state only when stale enrollment cleanup actually occurred.
14. Refreshes computer Group Policy, waits for the automatic MDM enrollment task, and triggers it.
15. Reports common retry states, including `0x8018002A` when user authentication/MFA is required.
16. Does not force a reboot.

## Required scope and permissions

Run locally as `NT AUTHORITY\SYSTEM` or an equivalent local administrator context through Datto RMM or another authorized endpoint-management platform.

Target Windows client endpoints. Exclude domain controllers and servers from broad deployment unless you have an explicit, separately approved use case.

The environment should already have:

- Active Directory domain membership.
- Hybrid Microsoft Entra Join configured where applicable.
- Microsoft Intune automatic enrollment configured for the target users/devices.
- The `Enable automatic MDM enrollment using default Microsoft Entra credentials` GPO or equivalent supported configuration.
- Appropriate MDM user scope and licensing.

## Safety rules

- Never hard-code an enrollment GUID, device ID, certificate thumbprint, UPN, or tenant ID captured from another device.
- Never delete all keys below `HKLM\SOFTWARE\Microsoft\Enrollments`.
- Never delete all OMADM accounts or EnterpriseMgmt tasks indiscriminately.
- Never run `dsregcmd /leave` as part of this MDM-cleanup workflow.
- Never unjoin the workstation from AD, delete the Entra device object, clear TPM keys, or force a reboot.
- Preserve healthy current-tenant `EnrollmentState = 1` enrollment records.
- Preserve valid Microsoft MDM certificates unless they are directly correlated to a stale enrollment.
- Expired Microsoft MDM certificates may be removed by the provided script because they are no longer usable for active MDM authentication.
- Preserve SCCM/co-management provider records such as `WMI_Bridge_SCCM_Server` unless a separate workflow explicitly targets them.

## Recommended execution

Use [scripts/EntraDeviceRegistrationStaleMdmCleanup.ps1](scripts/EntraDeviceRegistrationStaleMdmCleanup.ps1).

For broad Datto deployment, use a pilot ring first that includes both already-healthy and known-affected endpoints. Review the output classifications before widening the scope.

Typical outcomes:

- `HEALTHY CURRENT-TENANT MDM ENROLLMENT - NO CLEANUP REQUIRED`
- `STALE MDM STATE CLEANED`
- `CLEAN LOCAL MDM STATE - ENROLLMENT WAITING FOR USER AUTHENTICATION`
- `CLEAN LOCAL MDM STATE - AUTO-ENROLLMENT TASK PENDING`
- `NO STALE MDM ENROLLMENT DETECTED`

## What the script intentionally preserves

The script does not alter:

- `CloudDomainJoin\JoinInfo`
- `CloudDomainJoin\TenantInfo`
- the Entra device registration certificate
- Active Directory domain membership
- TPM-protected Entra device keys
- Windows Hello for Business keys
- user profiles
- valid current-tenant MDM enrollment records

If `DeviceAuthStatus` is `FAILED. Device is either disabled or deleted`, that is an Entra device-registration problem in addition to any local MDM issue. This cleanup workflow can still remove stale MDM remnants, but do not interpret MDM cleanup alone as repair of a deleted/disabled Entra device identity. Route identity repair to `$remediate-hybrid-entra-join` when required.

## Authentication after cleanup

A successful cleanup can expose the next stage of enrollment. For example, `0x8018002A` together with AAD Operational `0xCAA2000C`, `interaction_required`, or `AADSTS50076` means the new enrollment attempt reached Entra but requires interactive authentication/MFA.

Do not repeat MDM cleanup simply because MFA is required. Let the user satisfy the organization's existing authentication policy or troubleshoot the PRT/authentication path separately.

## Validation

After remediation, validate:

```powershell
dsregcmd /status
```

Expected identity state for a healthy Hybrid Entra joined client normally includes:

```text
AzureAdJoined : YES
DomainJoined  : YES
DeviceAuthStatus : SUCCESS
```

Check the automatic MDM enrollment policy:

```powershell
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM"
```

Check the root management marker:

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Enrollments" /v ExternallyManaged
```

Check enrollment tasks:

```powershell
Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object {$_.TaskPath -like "\Microsoft\Windows\EnterpriseMgmt\*"} |
    Select-Object TaskPath,TaskName,State
```

Check MDM certificates:

```powershell
Get-ChildItem Cert:\LocalMachine\My |
    Where-Object {$_.Issuer -match "Intune|Device Management|MDM"} |
    Select-Object Subject,Issuer,Thumbprint,NotBefore,NotAfter
```

Then confirm the device appears as a managed device in the intended Intune tenant.

## Microsoft references

- Microsoft Learn — Enroll a Windows device automatically using Group Policy: https://learn.microsoft.com/en-us/windows/client-management/mdm/enroll-a-windows-10-device-automatically-using-group-policy
- Microsoft Learn — Windows device enrollment guide for Microsoft Intune: https://learn.microsoft.com/en-us/intune/device-enrollment/windows/guide
- Microsoft Learn — Troubleshoot devices by using `dsregcmd`: https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd
- Microsoft Learn — Troubleshooting Windows device enrollment problems in Intune: https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors
- Microsoft Learn — Troubleshoot co-management auto-enrollment and `0x8018002A`: https://learn.microsoft.com/en-us/troubleshoot/mem/intune/comanage-configmgr/troubleshoot-co-management-auto-enrolling

See [references/decision-model.md](references/decision-model.md) for the cleanup decision model and [EXAMPLES.md](EXAMPLES.md) for example Datto use cases.
