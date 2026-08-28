# Microsoft Security Codex Skills

A public library of audit-first Codex skills and PowerShell tooling for Microsoft Intune and Hybrid Microsoft Entra Join operations in managed Windows estates. Helps resolve enrolment issues on devices migrated from previous Intune/hybrid tenants into another Intune tenant.

The workflows are designed for security and endpoint-management practitioners using controlled change processes, tenant isolation, pilot rings, and remote monitoring and management platforms such as Datto RMM.

## Skills

### Microsoft Endpoint Management

| Skill | Purpose | Change level |
|---|---|---|
| [`audit-intune-hybrid-prerequisites`](skills/microsoft-endpoint-management/audit-intune-hybrid-prerequisites/) | Collect prerequisite evidence and route a device to the correct workflow. | Read-only |
| [`remediate-hybrid-entra-join`](skills/microsoft-endpoint-management/remediate-hybrid-entra-join/) | Repair failed Hybrid Entra device identity after exact cloud and AD certificate correlation. | Controlled remediation |
| [`repair-intune-externally-managed`](skills/microsoft-endpoint-management/repair-intune-externally-managed/) | Correct the proven root-level `ExternallyManaged=1` Intune enrollment blocker. | Minimal registry change |
| [`repair-orphaned-intune-enrollment`](skills/microsoft-endpoint-management/repair-orphaned-intune-enrollment/) | Remove only a fully correlated orphaned MDM enrollment and trigger re-enrollment. | Targeted cleanup |
| [`repair-stale-intune-enrollment`](skills/microsoft-endpoint-management/repair-stale-intune-enrollment/) | Repair a manually correlated `0x8018000A` stale enrollment and route MFA/Conditional Access retry failures. | Targeted cleanup |
| [`entra-device-registration-stale-mdm-cleanup`](skills/microsoft-endpoint-management/entra-device-registration-stale-mdm-cleanup/) | Tenant-aware estate remediation for migrated Windows clients: preserve healthy current-tenant enrollment while cleaning stale/cross-tenant MDM state and retriggering enrollment. | Guarded automated cleanup |

## Infrastructure overview

These skills are intended for a Microsoft-managed Windows environment with:

- Microsoft Entra ID and Microsoft Intune.
- Hybrid Microsoft Entra joined Windows 10 or Windows 11 endpoints.
- On-premises Active Directory Domain Services and Microsoft Entra Connect when Hybrid Join repair is required.
- An Intune automatic-enrollment policy, normally delivered through Group Policy.
- A remote monitoring and management platform such as Datto RMM that can run PowerShell as Local SYSTEM.
- A secured administrative workstation or management server for Active Directory changes.
- Tenant-specific evidence, backup, and output locations protected as operational security data.
- Appropriate Entra, Intune, Active Directory, RMM, and change-management permissions.

Not every skill needs every component. The read-only prerequisite audit runs on the endpoint and helps identify which additional cloud or on-premises infrastructure must be checked. Each `SKILL.md` lists its exact requirements.

These workflows do not provision Intune, Entra Connect, Active Directory, Group Policy, or Datto RMM. They audit and repair enrollment or identity state in infrastructure that is already deployed and under authorized administration.

## Recommended sequence

1. Start with `audit-intune-hybrid-prerequisites` for an unknown device state.
2. Review the routing table and obtain any required Intune, Entra, or Active Directory evidence.
3. Select a remediation skill only when its documented gates are satisfied.
4. For broad migrated-device remediation, pilot `entra-device-registration-stale-mdm-cleanup` against a mixed ring of healthy and affected Windows workstations before widening deployment.
5. Use a tenant-specific change record and protected output location.
6. Verify the documented success conditions before expanding scope.

### Enrollment repair routing

| Observed pattern | Route |
|---|---|
| Hybrid identity failed because the Entra device is disabled or deleted | `remediate-hybrid-entra-join` |
| Root-level `ExternallyManaged=1`, commonly with `0x80180026` | `repair-intune-externally-managed` |
| Core enrollment is missing while matching tasks or OMADM state survives | `repair-orphaned-intune-enrollment` |
| Event 7016 or the GPO task reports `2149056522` / `0x8018000A` and one stale enrollment ID remains correlated locally | `repair-stale-intune-enrollment` |
| Migrated Windows estate contains mixed healthy endpoints and stale/cross-tenant MDM remnants and needs tenant-aware Local SYSTEM remediation | `entra-device-registration-stale-mdm-cleanup` |
| Retry reports `0x8018002A` plus `0xCAA2000C` / `AADSTS50076` | Stop cleanup and investigate the user authentication/PRT/MFA path; do not repeatedly remove MDM state |

Treat these as separate evidence classes. Never select a cleanup workflow from an error code alone, and never reuse an enrollment GUID or certificate thumbprint from another device.

## Installing a skill in Codex

Copy the required skill directory into your personal Codex skills directory:

```powershell
$source = ".\skills\microsoft-endpoint-management\audit-intune-hybrid-prerequisites"
$destination = Join-Path $env:USERPROFILE ".codex\skills\audit-intune-hybrid-prerequisites"
Copy-Item -LiteralPath $source -Destination $destination -Recurse
```

Restart Codex or begin a new task so it discovers the skill. Invoke it by name, for example:

```text
Use $audit-intune-hybrid-prerequisites to design a read-only Datto audit for this tenant.
```

For tenant-aware stale MDM cleanup across migrated Windows clients:

```text
Use $entra-device-registration-stale-mdm-cleanup to assess this endpoint and apply the guarded stale MDM cleanup workflow.
```

For a manually correlated single-device `0x8018000A` case:

```text
Use $repair-stale-intune-enrollment to audit this device and prepare an exact-target remediation plan.
```

Each skill contains its own `SKILL.md`, references, scripts, and an `EXAMPLES.md` file where appropriate.

## Important safety notes

- These workflows are tenant-neutral; supply or dynamically verify tenant-specific values at runtime.
- Never publish collected endpoint evidence, tenant identifiers, certificate material, approval manifests, or registry backups.
- Test in a lab and pilot ring before production use.
- Remediation scripts require appropriate administrative authorization and may change identity, registry, task, certificate, or Active Directory state.
- Broad endpoint cleanup scripts should target Windows clients only unless a skill explicitly documents server/DC support.
- Review every script and adapt it to your environment, policies, and change-control requirements.

## Feedback and contributions

Use [GitHub Issues](../../issues) for questions, suggestions, and defect reports. Please remove customer names, tenant IDs, device IDs, logs, and other sensitive data before posting.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidance and [`SECURITY.md`](SECURITY.md) for responsible vulnerability reporting.

## License

Released under the [MIT License](LICENSE). The software is provided without warranty; you are responsible for validating suitability and safety in your environment.
