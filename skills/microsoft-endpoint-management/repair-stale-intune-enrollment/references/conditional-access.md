# Conditional Access and MFA stage

`0x8018002A` is not evidence that stale-state cleanup failed. When the same attempt records AAD Operational `0xCAA2000C`, `interaction_required`, or `AADSTS50076` for an Intune enrollment resource, token issuance requires user interaction.

## Investigation

1. Preserve the timestamp, user, device, resource, trace ID, and correlation ID from the endpoint event.
2. Locate the matching Entra sign-in and inspect the Conditional Access tab.
3. Identify the exact policy and grant control requiring MFA. Confirm whether Intune enrollment MFA settings or another policy also applies.
4. Confirm the affected user and device belong to the approved migration or remediation population.

## Safe remediation pattern

Use a dedicated, named cohort owned through change control. Scope it to the smallest affected population and shortest approved duration. Exclude that cohort only from the policy causing MFA for the enrollment flow, or use another tenant-approved design that permits enrollment without weakening unrelated access. Pilot and monitor sign-ins, remove membership immediately after verified enrollment, and retain an audit trail.

Do not disable MFA tenant-wide, exclude all users, exclude broad admin groups, suppress risk-based controls without security approval, or leave an open-ended exception. A silent Local SYSTEM job cannot complete an interactive MFA challenge. If policy owners will not approve an exception, use an authorized interactive enrollment path instead.

After policy/cohort treatment, trigger a fresh enrollment attempt. Do not rerun local cleanup unless new evidence independently proves new stale state.
