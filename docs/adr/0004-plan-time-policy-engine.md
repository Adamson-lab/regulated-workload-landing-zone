# ADR-0004: A plan-time Python engine alongside Config and Security Hub

**Status:** Accepted

## Context
AWS Config and Security Hub detect non-compliance **after** deployment. In a CDE,
an IGW that existed for 20 minutes is still a reportable segmentation failure.
Generic scanners such as checkov and tfsec don't know our scope tags, our retention
requirement or our HIPAA allowlist, and they don't emit framework clause references.

## Decision
- `rlz` evaluates `terraform show -json` output **before apply**.
- Checks are scope-aware (`compliance-scope` tag), parameterized from the catalog (retention days), and emit SARIF with clause references.
- checkov still runs in CI as an independent second opinion (soft-fail).
- Config and Security Hub remain the runtime backstop for click-ops and drift.

## Consequences
- ✅ Shift-left: violations are found in the PR, not in the audit.
- ✅ No dependencies beyond PyYAML, so it is easy to review and runs offline.
- ⚠️ It only sees what Terraform manages. SCPs and runtime detection cover the rest.
