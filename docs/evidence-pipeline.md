# Evidence pipeline: tamper-evident by construction

The usual audit evidence is screenshots in a shared drive. Anyone can edit
them and nobody can prove when they were taken. Here, each evidence pack is a
**hash chain sealed into WORM storage**.

## Hash chain

```mermaid
flowchart LR
    G["GENESIS<br/>000…000"] --> L1
    A1["change/terraform-plan.json<br/>sha256 = a1…"] --> L1["link₁ = H(genesis ‖ a1 ‖ path)"]
    L1 --> L2["link₂ = H(link₁ ‖ b2 ‖ path)"]
    A2["governance/catalog.yaml<br/>sha256 = b2…"] --> L2
    L2 --> L3["…"]
    A3["scan/findings.json"] --> L3
    L3 --> L7["link₇"]
    A7["scope/topology.yaml"] --> L7
    L7 --> SEAL[("SEAL<br/>written to s3://…audit-evidence<br/>Object Lock 7y")]
    style SEAL fill:#065f46,color:#fff
```

Change any byte, reorder entries, inject a file or delete one, and
`python -m rlz verify` fails. Each case is covered by a test in
[`tests/test_evidence_and_reports.py`](../tests/test_evidence_and_reports.py).

## Collection flow

```mermaid
sequenceDiagram
    autonumber
    participant CRON as evidence-collection.yml (quarterly)
    participant TF as terraform show -json
    participant RLZ as rlz evidence
    participant S3 as audit-evidence bucket (WORM)
    actor QSA as Auditor
    CRON->>TF: live plan of prod
    TF-->>RLZ: plan.json
    RLZ->>RLZ: scan · posture · crosswalk · scope report
    RLZ->>RLZ: hash each artifact → chain → seal
    RLZ->>S3: put pack (Object Lock COMPLIANCE 2555d)
    QSA->>S3: download pack (auditor role + MFA)
    QSA->>QSA: python -m rlz verify pack/
    Note over QSA: ✅ intact. Each artifact lists the controls it evidences,<br/>so it maps to PCI/HIPAA/SOC 2 clauses via the crosswalk.
```

## Pack layout

```text
evidence/2026-Q4/
├── manifest.json            # entries[{path, sha256, chain, controls[]}], seal, created_utc
└── artifacts/
    ├── change/terraform-plan.json      → RLZ-CHG-01
    ├── governance/catalog.yaml         → RLZ-EVD-01
    ├── governance/crosswalk.md         → RLZ-EVD-01
    ├── scan/findings.json              → all automated controls
    ├── scan/posture.json               → RLZ-EVD-01
    ├── scope/scope-report.md           → RLZ-DAT-01, RLZ-NET-01
    └── scope/topology.yaml             → RLZ-GOV-02
```
Use `--attach` to add exports such as Security Hub reports, Config snapshots or restore-test job JSON.
