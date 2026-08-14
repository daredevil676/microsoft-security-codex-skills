---
name: audit-intune-hybrid-prerequisites
description: Run a tenant-neutral, read-only Windows prerequisite audit before repairing Microsoft Intune enrollment or Hybrid Entra Join. Use through Datto RMM to collect tenant identity, dsregcmd health, MDM policy, ExternallyManaged state, enrollment GUID relationships, EnterpriseMgmt tasks, MDM certificates, OMADM remnants, event evidence, and connectivity, then route the device to the correct remediation skill without making changes.
---

# Audit Intune and Hybrid Prerequisites

Use `scripts/Get-IntuneHybridPrerequisites.ps1` before any remediation skill. Read [references/routing.md](references/routing.md) when interpreting results.

## What it does

Collect read-only endpoint evidence about Hybrid Entra identity, Intune auto-enrollment policy, local MDM enrollment records, EnterpriseMgmt tasks, MDM certificates, OMADM remnants, relevant event logs, and service connectivity. Classify the observed state and route the device to the correct remediation workflow without changing the endpoint.

## What it is used for

Use this as the first step when a Windows device is missing from Intune, is not checking in, reports an MDM enrollment error, or has a failed Hybrid Entra device identity. It separates identity failures, the `ExternallyManaged` enrollment blocker, `0x8018000A` stale-enrollment evidence, possible orphaned MDM state, healthy Hybrid identity requiring cloud-side review, and cases that require manual investigation.

## Infrastructure requirements

- Hybrid Microsoft Entra joined or domain-joined Windows endpoints to assess. Windows Server is detected but is not treated as an Intune client-remediation target.
- Microsoft Entra ID and, where applicable, Microsoft Intune with automatic MDM enrollment policy.
- Datto RMM or another authorized mechanism capable of running PowerShell as Local SYSTEM.
- The verified Microsoft Entra Tenant ID supplied at runtime.
- Network access to Microsoft identity and device-management endpoints unless connectivity tests are intentionally skipped.
- A protected, tenant-specific output location for JSON evidence.
- Intune, Entra, and Active Directory administrative access for the human reviewer to obtain cloud-side evidence that the endpoint cannot prove.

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
