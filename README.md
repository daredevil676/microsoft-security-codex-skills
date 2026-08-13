# Microsoft Security Codex Skills

A public library of audit-first Codex skills and PowerShell tooling for Microsoft Intune and Hybrid Microsoft Entra Join operations in managed Windows estates.

The workflows are designed for security and endpoint-management practitioners using controlled change processes, tenant isolation, pilot rings, and remote monitoring and management platforms such as Datto RMM.

## Skills

### Microsoft Endpoint Management

| Skill | Purpose | Change level |
|---|---|---|
| [`audit-intune-hybrid-prerequisites`](skills/microsoft-endpoint-management/audit-intune-hybrid-prerequisites/) | Collect prerequisite evidence and route a device to the correct workflow. | Read-only |
| [`remediate-hybrid-entra-join`](skills/microsoft-endpoint-management/remediate-hybrid-entra-join/) | Repair failed Hybrid Entra device identity after exact cloud and AD certificate correlation. | Controlled remediation |
| [`repair-intune-externally-managed`](skills/microsoft-endpoint-management/repair-intune-externally-managed/) | Correct the proven root-level `ExternallyManaged=1` Intune enrollment blocker. | Minimal registry change |
| [`repair-orphaned-intune-enrollment`](skills/microsoft-endpoint-management/repair-orphaned-intune-enrollment/) | Remove only a fully correlated orphaned MDM enrollment and trigger re-enrollment. | Targeted cleanup |

## Recommended sequence

1. Start with `audit-intune-hybrid-prerequisites`.
2. Review the routing table and obtain any required Intune, Entra, or Active Directory evidence.
3. Select a remediation skill only when every documented gate is satisfied.
4. Run the remediation skill in audit mode first.
5. Use a tenant-specific change record, output directory, and pilot group.
6. Verify the documented success conditions before expanding scope.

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

Each skill contains its own `SKILL.md`, references, scripts, and an `EXAMPLES.md` file where appropriate.

## Important safety notes

- These workflows are tenant-neutral; supply verified tenant-specific values at runtime.
- Never publish collected endpoint evidence, tenant identifiers, certificate material, approval manifests, or registry backups.
- Test in a lab and pilot ring before production use.
- Remediation scripts require appropriate administrative authorization and may change identity, registry, task, certificate, or Active Directory state.
- Review every script and adapt it to your environment, policies, and change-control requirements.

## Feedback and contributions

Use [GitHub Issues](../../issues) for questions, suggestions, and defect reports. Please remove customer names, tenant IDs, device IDs, logs, and other sensitive data before posting.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidance and [`SECURITY.md`](SECURITY.md) for responsible vulnerability reporting.

## License

Released under the [MIT License](LICENSE). The software is provided without warranty; you are responsible for validating suitability and safety in your environment.
