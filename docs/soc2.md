# SOC 2: Trust Services Criteria coverage

SOC 2 Type II tests whether controls **operated effectively over a period**
(usually 6–12 months). The auditor samples evidence across that period, so
continuous, timestamped, tamper-evident evidence is what makes the audit
cheap.

```mermaid
flowchart TB
    subgraph CC["Common Criteria (Security)"]
        CC4["CC4.1/4.2 Monitoring<br/>Security Hub · evidence packs"]
        CC6["CC6.1/6.3/6.6/6.7 Logical access & boundaries<br/>SCPs · boundary · KMS · TLS · segmentation"]
        CC7["CC7.1–7.3 System operations<br/>Config · GuardDuty · Inspector · WORM logs"]
        CC8["CC8.1 Change management<br/>compliance-gate on every PR"]
        CC9["CC9.2 Vendor risk<br/>BAA-eligible services only"]
        CC3["CC3.2 Risk identification<br/>region guardrail · data classification"]
    end
    subgraph AV["Availability"]
        A12["A1.2/A1.3 Backup & recovery testing<br/>vault lock · restore testing plan"]
    end
    subgraph CF["Confidentiality"]
        C11["C1.1 Identify & protect confidential info<br/>tags · Macie · alias/rlz-confidential"]
    end
```

## Type II evidence calendar (automated)

```mermaid
gantt
    title SOC 2 Type II observation period — evidence generated without human effort
    dateFormat  YYYY-MM-DD
    axisFormat  %b
    section Continuous
    Org CloudTrail → WORM               :active, 2026-01-01, 365d
    Security Hub PCI/FSBP scoring       :active, 2026-01-01, 365d
    section Every PR
    compliance-gate SARIF + comment     :active, 2026-01-01, 365d
    section Monthly
    Restore test (AWS Backup)           :crit, 2026-01-15, 1d
    Restore test                        :crit, 2026-02-15, 1d
    Restore test                        :crit, 2026-03-15, 1d
    section Quarterly
    Sealed evidence pack Q1             :milestone, 2026-04-01, 0d
    Sealed evidence pack Q2             :milestone, 2026-07-01, 0d
    Sealed evidence pack Q3             :milestone, 2026-10-01, 0d
    Sealed evidence pack Q4             :milestone, 2027-01-01, 0d
```

## Auditor sampling, answered by the engine

| Auditor request | Answer |
|---|---|
| "Show me every infrastructure change in Q3 and its approval" | Git history plus `compliance-gate` runs; each run archives `rlz.md`/`rlz.sarif` |
| "Prove logs couldn't have been altered" | Object Lock COMPLIANCE config + CloudTrail digest validation + `rlz verify` |
| "Show backups were tested" | AWS Backup restore-testing job history (monthly) |
| "Which controls address CC6.6?" | Reverse index in [crosswalk.md](crosswalk.md): RLZ-NET-01, RLZ-NET-02 |
