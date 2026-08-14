---
name: remediate-hybrid-entra-join
description: Audit and conservatively remediate domain-joined Windows devices whose Hybrid Microsoft Entra identity reports AzureAdJoined YES and DeviceAuthStatus FAILED because the Entra device is disabled or deleted. Use for Datto RMM estate discovery, exact on-prem AD userCertificate correlation, centralized AD cleanup, approval manifests, and controlled dsregcmd re-registration. Do not use for devices with DeviceAuthStatus SUCCESS and only an Intune enrollment problem.
---

# Remediate Hybrid Entra Join

Use an audit-first, two-stage workflow. Read [references/decision-model.md](references/decision-model.md) before proposing changes and [references/tenant-profile.md](references/tenant-profile.md) when starting work for any tenant.

## What it does

Identify domain-joined Windows devices whose Hybrid Entra registration points to a disabled or deleted Entra device object. Correlate the failed endpoint Device ID to exactly one certificate value on the matching on-premises AD computer object, back up and remove only that value, generate an approval manifest, and then perform a controlled endpoint re-registration.

## What it is used for

Use this when `dsregcmd /status` shows `DomainJoined : YES`, `AzureAdJoined : YES`, and `DeviceAuthStatus : FAILED` because the Entra device is disabled or deleted. It repairs the Hybrid Entra identity trust path; it is not an Intune-only enrollment cleanup workflow.

## Infrastructure requirements

- Domain-joined Windows endpoints intended to use Hybrid Microsoft Entra Join.
- On-premises Active Directory Domain Services with access to the computer objects and their multivalued `userCertificate` attributes.
- Microsoft Entra ID containing the synchronized device objects.
- Microsoft Entra Connect configured and operating for the target AD scope.
- Datto RMM or another authorized Local SYSTEM execution channel for endpoint discovery and repair.
- One designated, secured management host or writable domain controller with the Active Directory PowerShell module for centralized certificate cleanup.
- A verified Tenant ID, AD DNS domain, computer OU search base, pinned writable DC, and Entra Connect operational owner.
- Tenant-separated evidence, certificate backups, approval manifests, SHA-256 hashes, change tickets, and pilot rings.
- Authorized AD and Entra administrators able to confirm object state, approve the change, and monitor synchronization.

## Workflow

1. Run `scripts/Get-HybridJoinEvidence.ps1` through Datto on endpoints.
2. Treat only `CANDIDATE_FAILED_DELETED` results as candidates. Leave healthy and unknown devices untouched.
3. Merge endpoint CSV evidence per tenant; never mix tenants.
4. Run `scripts/Invoke-HybridJoinAdCleanup.ps1` from one designated management host or DC. Do not run modifying copies on every DC because AD data replicates.
5. Audit first. Require an exact match between the failed endpoint DeviceId and exactly one certificate CN in that AD computer's multivalued `userCertificate`.
6. Back up the exact DER certificate value, remove only that value, verify removal on the pinned DC, and allow AD/Entra Connect synchronization.
7. Distribute the generated approval CSV plus SHA-256 to Datto.
8. Run `scripts/Invoke-HybridJoinEndpointRepair.ps1` only for approved endpoints. It must revalidate the same failed DeviceId and tenant before `dsregcmd /leave`.
9. Verify DomainJoined YES, AzureAdJoined YES, expected TenantId, and DeviceAuthStatus SUCCESS.

## Tenant isolation

- Build a new tenant profile for every customer or tenant. Never reuse a Tenant ID, AD search base, DC, evidence CSV, approval manifest, hash, or change ticket across tenants.
- Keep one output directory and evidence set per tenant and change window.
- Treat hostname reuse across different AD domains as distinct devices.
- Re-run discovery in the target tenant even when its symptoms resemble a previous tenant.

## Guardrails

- Never delete certificates by age, expiry, issuer, or count.
- Never clear the entire `userCertificate` attribute.
- Never delete MDM enrollment registry branches, EnterpriseMgmt tasks, or Intune certificates in this workflow.
- Never force a reboot.
- Never treat MDM URL presence as proof of Intune enrollment.
- If DeviceAuthStatus is SUCCESS, route an Intune-only symptom back through `$audit-intune-hybrid-prerequisites` so stale, orphaned, and `ExternallyManaged` states remain distinct.
- Keep audit and remediation explicit; require change control and pilot rings.

## Rollback

Restore only the backed-up binary AD certificate value if an approved rollback requires it. Local `dsregcmd /leave` has no exact private-key rollback; recovery is valid automatic re-registration.
