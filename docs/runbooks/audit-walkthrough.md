# Runbook: auditor walkthrough (QSA / SOC 2 / HIPAA assessor)

| Step | Command / action | Answers |
|---|---|---|
| 1 | Give the auditor `rlz-auditor-readonly` (MFA required, 4h sessions) | Read-only access with no screenshots |
| 2 | `python -m rlz crosswalk` → hand over `docs/crosswalk.md` | "Which control satisfies clause X?" |
| 3 | `python -m rlz verify evidence/2026-Q4` | "Has this evidence been altered?" |
| 4 | `python -m rlz scope --topology examples/topology.yaml` | PCI 12.5.2 scope confirmation + diagram |
| 5 | Open `out/*.html` posture dashboard | Point-in-time posture per framework |
| 6 | Security Hub → PCI DSS v4.0.1 standard score | Runtime compliance across accounts |
| 7 | Show a blocked PR (code-scanning alert with clauses) | Change management operating (CC8.1, 6.5.x) |
| 8 | AWS Backup → restore testing jobs | Recovery tested (A1.3, 164.308(a)(7)) |
