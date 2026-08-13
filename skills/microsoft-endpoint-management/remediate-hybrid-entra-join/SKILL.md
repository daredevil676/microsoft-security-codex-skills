---
name: remediate-hybrid-entra-join
description: Audit and conservatively remediate domain-joined Windows devices whose Hybrid Microsoft Entra identity reports AzureAdJoined YES and DeviceAuthStatus FAILED because the Entra device is disabled or deleted. Use for Datto RMM estate discovery, exact on-prem AD userCertificate correlation, centralized AD cleanup, approval manifests, and controlled dsregcmd re-registration. Do not use for devices with DeviceAuthStatus SUCCESS and only an Intune enrollment problem.
---

# Remediate Hybrid Entra Join

Use an audit-first, two-stage workflow. Read [references/decision-model.md](references/decision-model.md) before proposing changes and [references/tenant-profile.md](references/tenant-profile.md) when starting work for any tenant.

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
- If DeviceAuthStatus is SUCCESS, route an Intune-only symptom to `$repair-orphaned-intune-enrollment`.
- Keep audit and remediation explicit; require change control and pilot rings.

## Rollback

Restore only the backed-up binary AD certificate value if an approved rollback requires it. Local `dsregcmd /leave` has no exact private-key rollback; recovery is valid automatic re-registration.
