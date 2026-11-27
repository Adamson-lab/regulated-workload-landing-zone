# Runbook: onboard a new regulated account

1. **Decide the regime** with GRC. Ask whether it will store, process or transmit PAN (→ `PCI-CDE`), connect to the CDE (→ `PCI-Connected`), or hold PHI (→ `HIPAA`). If the answer is unclear, model it in `examples/topology.yaml` and run `python -m rlz scope`.
2. **Confirm the BAA** (HIPAA) or **AOC / processor contracts** (PCI) are in place.
3. **Open a PR** adding the account to `terraform/envs/prod` (provider alias, `workload-baseline`, `kms`, `backup`, and `network-cde` for CDE accounts).
4. **compliance-gate** must be green. CODEOWNERS requires a `@security` and a `@grc` approval.
5. **Create and move the account** into the target OU. SCPs apply immediately.
6. **Apply.** Delegated-admin auto-enable turns on GuardDuty, Security Hub, Inspector, Macie and Config within minutes.
7. **Verify** in Security Hub that the account shows the `rlz-regulated` configuration policy and the PCI DSS 4.0.1 standard.
8. **Update scope**: add the account's systems to `topology.yaml` and merge. The next evidence pack records the scope change (PCI 12.5.2).

```mermaid
stateDiagram-v2
    [*] --> Requested
    Requested --> ScopeDecided: GRC + rlz scope
    ScopeDecided --> PRGreen: compliance-gate ✅ + 2 approvals
    PRGreen --> InOU: CreateAccount + MoveAccount
    InOU --> Monitored: auto-enable detective controls
    Monitored --> Baselined: terraform apply
    Baselined --> InScopeRegister: topology.yaml updated
    InScopeRegister --> [*]
    InOU --> Suspended: anomaly / offboarding
    Suspended --> [*]
```
