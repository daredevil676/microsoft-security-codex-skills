---
name: audit-intune-hybrid-prerequisites
description: Run a tenant-neutral, read-only Windows prerequisite audit before repairing Microsoft Intune enrollment or Hybrid Entra Join. Use through Datto RMM to collect tenant identity, dsregcmd health, MDM policy, ExternallyManaged state, enrollment GUID relationships, EnterpriseMgmt tasks, MDM certificates, OMADM remnants, event evidence, and connectivity, then route the device to the correct remediation skill without making changes.
---

# Audit Intune and Hybrid Prerequisites

Use `scripts/Get-IntuneHybridPrerequisites.ps1` before any of the three remediation skills. Read [references/routing.md](references/routing.md) when interpreting results.

## Workflow

1. Create a tenant-specific Datto component and supply the verified `ExpectedTenantId` and a non-sensitive customer label.
2. Run the script as Local SYSTEM across a pilot, then the intended Windows scope.
3. Keep results separated by tenant. Protect JSON because it contains device-management metadata.
4. Review the classification and all failed gates. Never remediate from classification alone when required cloud or AD evidence is still missing.
5. Obtain tenant-side evidence that the endpoint cannot provide, including Intune record state, MDM scope/licensing, Entra object state, Entra Connect scope, and AD certificate correlation.
6. Route only after evidence matches a defined repair class.

## Guardrails

- Keep this skill read-only. Do not add a remediation mode.
- Never run `dsregcmd /leave`, modify registry values, remove tasks/certificates, or write to AD.
- Never mix evidence between tenants.
- Do not emit UPNs unless the user explicitly requests and protects them.
- Treat Windows Server as an investigation class, not an Intune client-remediation target.
- Treat missing or contradictory evidence as manual review.
