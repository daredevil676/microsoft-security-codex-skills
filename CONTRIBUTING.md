# Contributing

Issues and pull requests are welcome.

## Before opening an issue

- Search existing issues first.
- Remove tenant names, tenant IDs, device IDs, user identifiers, certificates, tokens, logs, and customer data.
- State which skill and script are involved.
- Include the audit classification, expected result, and sanitized observed result.
- For a proposed remediation change, explain the safety gates, rollback path, and validation method.

## Pull requests

Keep changes tenant-neutral and audit-first. Update the relevant `SKILL.md`, references, and examples when behavior changes. PowerShell changes should preserve exact-target checks, explicit confirmation switches, useful exit codes, and non-destructive audit mode.

By contributing, you agree that your contribution is licensed under the repository's MIT License.
