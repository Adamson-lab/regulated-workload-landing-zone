# 🛡️ Regulated-Workload Landing Zone — PCI DSS · HIPAA · SOC 2

> **#31 in a series of hands-on repos that solve real problems for C-suite leaders at Fortune 500 companies, banks, federal agencies and parastatals.**

**The board-level problem.** A company that takes card payments, holds patient records and sells B2B SaaS answers to **three auditors**: a PCI QSA, a HIPAA assessor and a SOC 2 CPA firm. Each audit is run as its own project, so the same controls get built three times, evidence turns into a screenshot hunt every quarter, and the cardholder data environment (CDE) slowly spreads until *everything* is in PCI scope. The CISO can't answer the CFO's question: *"How compliant are we right now, and what will the next audit cost?"*

**What this repo does.** It is a working AWS landing zone plus a compliance engine, built on one idea:

> **Implement each control once. Map it to every framework. Prove it continuously.**

| Executive outcome | How this repo delivers it |
|---|---|
| **Smaller audit scope, lower QSA cost** | The CDE gets its own OU and account with no internet path. A scope calculator works out PCI categories from the real topology and catches scope leaks. |
| **One control set, three audits** | 20 unified controls → **94 clause mappings** across PCI DSS v4.0.1, HIPAA and SOC 2 ([crosswalk](docs/crosswalk.md)) |
| **Non-compliant change can't ship** | Every Terraform plan is scanned. Findings show up as GitHub code-scanning alerts that cite clause numbers, and critical findings block the merge. |
| **Audit evidence in minutes, not weeks** | Evidence packs are hash-chained and stored in an Object-Lock bucket. `rlz verify` shows an auditor that nothing was altered. |
| **Ransomware-resilient** | WORM logs (6 years, COMPLIANCE mode), backup vaults with vault lock, and copies to an isolated account. |

---

## Architecture at a glance

%%{init: {"flowchart": {"nodeSpacing": 50, "rankSpacing": 60, "padding": 20, "curve": "stepBefore"}}}%%
flowchart TB
    subgraph ORG["AWS Organization — guardrails inherited by OU"]
        direction TB

        MGMT["🏛️ Management<br/>Orgs · Identity Center · SCPs"]

        subgraph SEC["Security OU"]
            direction LR
            LOG["🗄️ Log Archive<br/>Org CloudTrail · S3 Object Lock 6y"]
            TOOL["🔎 Security Tooling<br/>GuardDuty · Security Hub PCI 4.0.1<br/>Inspector · Macie · Config packs"]
            BKP["💾 Isolated Backup<br/>vault lock · cross-account copy"]
        end

        subgraph INF["Infrastructure OU"]
            direction LR
            NET["🌐 Network Hub<br/>Transit GW · Network Firewall<br/>egress allow-list"]
            SHR["🔑 Shared Services<br/>DNS · PKI · KMS custodians"]
        end

        subgraph WL["Workloads OU"]
            direction LR

            subgraph PCI["PCI-CDE OU  +scp:cde-no-internet"]
                direction LR
                CDE["💳 pay-cde-prod<br/>NO IGW · NO public IP"]
                CDE_PAD[" "]
                CDE ~~~ CDE_PAD
            end

            subgraph PCIC["PCI-Connected OU"]
                EDGE["🧱 pay-edge<br/>ALB + WAF"]
            end

            subgraph HIP["HIPAA OU  +scp:hipaa-eligible"]
                CLIN["🩺 clinical-prod<br/>BAA services only"]
            end

            subgraph S2["SOC2-General OU"]
                SAAS["☁️ saas-prod"]
            end
        end

        SBX["🧪 Sandbox OU<br/>never connects to CDE"]
        SUS["⛔ Suspended OU<br/>deny-all quarantine"]
    end

    MGMT --> SEC
    MGMT --> INF
    MGMT --> WL

    CDE -. all logs .-> LOG
    CLIN -. all logs .-> LOG

    EDGE -->|inspected| NET
    NET --> CDE

    TOOL -. findings .-> MGMT

    classDef cde fill:#7f1d1d,stroke:#fca5a5,color:#fff
    classDef phi fill:#1e3a8a,stroke:#93c5fd,color:#fff
    classDef sec fill:#3f3f46,stroke:#a1a1aa,color:#fff
    classDef spacer fill:transparent,stroke:transparent,color:transparent

    class CDE cde
    class CLIN phi
    class LOG,TOOL,BKP sec
    class CDE_PAD spacer


### The core idea — one control, three frameworks

```mermaid
flowchart LR
    subgraph IMPL["Implemented once"]
        T["Terraform module<br/>log-archive"]
        S["SCP<br/>protect-security-services"]
        C["Automated check<br/>LOG-ARCHIVE-OBJECT-LOCK"]
    end
    CTRL{{"RLZ-LOG-02<br/>Immutable log archive<br/>WORM · 2190 days"}}
    T & S & C --> CTRL
    CTRL --> P["PCI DSS 10.3.3 · 10.5.1"]
    CTRL --> H["HIPAA 164.316(b)(2)(i) · 164.312(c)(1)"]
    CTRL --> O["SOC 2 CC7.2 · CC7.3"]
    P & H & O --> E[("Sealed evidence pack<br/>sha256 hash chain")]
    style CTRL fill:#065f46,color:#fff,stroke:#34d399
```

### Change pipeline — compliance as a merge gate

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Engineer
    participant GH as GitHub PR
    participant CI as compliance-gate.yml
    participant TF as terraform plan
    participant RLZ as rlz engine
    participant CS as Code Scanning
    participant AWS as AWS (OIDC read-only)
    Dev->>GH: push change to terraform/
    GH->>CI: pull_request
    CI->>CI: pytest (engine) · fmt · validate · checkov
    CI->>AWS: AssumeRoleWithWebIdentity (plan role)
    CI->>TF: plan -out tfplan → show -json
    TF-->>RLZ: plan.json
    RLZ->>RLZ: 20 checks × catalog → findings with PCI/HIPAA/SOC2 clauses
    RLZ-->>CS: rlz.sarif (alerts on PR diff)
    RLZ-->>GH: sticky comment: posture % per framework
    alt critical/high finding
        CI-->>GH: ❌ status check fails — merge blocked
    else clean
        CI-->>GH: ✅ mergeable · report artifact archived
    end
```

### Defense in depth — four guardrail layers

```mermaid
flowchart LR
    A["① Preventive — Org level<br/>SCPs · tag policies · RCPs<br/><i>cannot happen</i>"] --> B["② Preventive — Change level<br/>rlz plan scan · checkov<br/><i>cannot merge</i>"]
    B --> C["③ Detective — Runtime<br/>Config packs · Security Hub PCI<br/>GuardDuty · Macie · Inspector<br/><i>found in minutes</i>"]
    C --> D["④ Responsive — Recovery & proof<br/>vault-locked backups · WORM logs<br/>sealed evidence · runbooks<br/><i>recover & prove</i>"]
    style A fill:#14532d,color:#fff
    style B fill:#166534,color:#fff
    style C fill:#a16207,color:#fff
    style D fill:#7f1d1d,color:#fff
```

More diagrams: **[docs/architecture.md](docs/architecture.md)** (network, KMS hierarchy, SCP inheritance, account vending, detection pipeline) · **[docs/pci-scoping.md](docs/pci-scoping.md)** · **[docs/hipaa.md](docs/hipaa.md)** · **[docs/soc2.md](docs/soc2.md)** · **[docs/evidence-pipeline.md](docs/evidence-pipeline.md)**. Rendered SVGs of all of them are in [`docs/diagrams/`](docs/diagrams/).

---

## Hands-on: run it in 2 minutes (no AWS account needed)

**Windows / PowerShell**
```powershell
cd C:\Users\User\Downloads\regulated-workload-landing-zone
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\scripts\demo.ps1
```

**macOS / Linux**
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
make demo
```

### What you'll see

**1. A compliant plan passes; a drifted plan is blocked.**
```text
$ python -m rlz scan --plan examples/plan-noncompliant.json
❌ BLOCKED — critical compliance findings
| Framework      | Clauses mapped | Clauses failing | Posture |
| PCI DSS v4.0.1 |             33 |              21 |   36.4% |
| HIPAA          |             20 |              15 |   25.0% |
| SOC 2          |             15 |              10 |   33.3% |
| critical | NET-CDE-NO-IGW | module.network_cde.aws_internet_gateway.debug | Internet gateway attached inside PCI CDE | 1.3.1, 1.3.2, 1.4.1, 1.4.4 | 164.312(e)(1) | CC6.6 |
| critical | LOG-ARCHIVE-OBJECT-LOCK | ...object_lock_configuration.archive | Retention mode 'GOVERNANCE'; COMPLIANCE required | 10.3.3, 10.5.1 | ...
| critical | GOV-HIPAA-ELIGIBLE | ...aws_lightsail_instance.reporting | not on the HIPAA-eligible allowlist (no BAA coverage) | | 164.308(b)(1) | CC9.2 |
... 15 findings, every one traced to clauses
```

**2. The scope calculator catches what a QSA would find on day one.**
```text
$ python -m rlz scope --topology examples/topology-drift.yaml
❌ PCI 4.2.1: CHD flow tokenizer -> card-vault-db is not encrypted in transit
❌ PCI 12.5.2: analytics-lake handles CHD but is not declared as CDE (scope leak — it is now in scope)
❌ PCI 1.4.1: dev-sandbox (sandbox) <-> payment-api (cde) connects untrusted zone to CDE without inspection
❌ HIPAA 164.312(e)(1): PHI flow ehr-ingest -> clinical-records is not encrypted in transit
❌ PCI 1.2.3: fraud-ml holds CHD but lives in zone 'corp-workloads', not 'cde'
```
It also **generates the scope diagram** from the result. See [docs/scope-report-drift.md](docs/scope-report-drift.md).

**3. Evidence an auditor can verify, not just trust.**
```text
$ python -m rlz evidence --plan examples/plan-compliant.json --topology examples/topology.yaml --out evidence/2026-Q4
Evidence pack sealed: evidence/2026-Q4  seal=05f4ebac63d37fed…  (7 artifacts)
$ python -m rlz verify evidence/2026-Q4
✅ evidence pack intact
# now edit any artifact and re-run verify:
❌ evidence pack FAILED verification:  - content altered: scan/findings.json  - seal mismatch
```

**4. An HTML posture dashboard** (`out/plan-noncompliant.html`) with a gauge per framework, every finding, and the status of each control.

### Try breaking it yourself
| Exercise | Edit | Expected result |
|---|---|---|
| Open SSH to the world | `scripts/gen_examples.py`: add port 22 `0.0.0.0/0` to `aws_security_group.app` in `compliant()` | `NET-SG-NO-OPEN-INGRESS` → PCI 1.2.1/1.3.1 |
| Shorten log retention | set `days` to `365` in the object-lock config | `LOG-ARCHIVE-OBJECT-LOCK` fails (< 2190d HIPAA retention) |
| Copy PANs to analytics | add `carries: [chd]` to `orders-service → analytics-lake` in `topology.yaml` | analytics-lake becomes **CDE** + 12.5.2 scope-leak violation |
| Tamper with evidence | change one byte in `out/evidence-pack/artifacts/...` | `rlz verify` exits 2 |
| Add a control | append to `controls/catalog.yaml`, add a `@check` in `engine/rlz/checks.py` | `test_every_check_is_bound_to_a_control` enforces the binding |

---

## Repository layout

```text
regulated-workload-landing-zone/
├── controls/catalog.yaml          # ★ unified control catalog — single source of truth
├── engine/rlz/                    # compliance engine (pure Python + PyYAML)
│   ├── checks.py                  #   20 plan-time checks, each bound to a control
│   ├── scope.py                   #   PCI/HIPAA scope calculator + Mermaid generator
│   ├── evidence.py                #   hash-chained, tamper-evident evidence packs
│   ├── report.py                  #   SARIF · Markdown · crosswalk · HTML dashboard
│   └── cli.py                     #   scan | scope | crosswalk | evidence | verify | demo
├── policies/scp/                  # 6 deny-list SCPs (root guard, regions, CDE, HIPAA BAA…)
├── terraform/
│   ├── modules/
│   │   ├── organization/          #   OUs per regime, SCP + tag policy attachment
│   │   ├── log-archive/           #   org trail, Object Lock COMPLIANCE, KMS
│   │   ├── security-tooling/      #   GuardDuty, Security Hub PCI 4.0.1, Inspector, Macie, Config packs
│   │   ├── network-cde/           #   isolated CDE VPC, TGW inspection, PrivateLink, NACLs
│   │   ├── kms/                   #   key per data class, admin≠user separation
│   │   ├── workload-baseline/     #   permission boundary, OIDC deployer, auditor role
│   │   └── backup/                #   vault lock, cross-account copy, restore testing
│   └── envs/prod/                 # multi-account composition (assume-role providers)
├── examples/                      # plan JSONs + topologies (clean and drifted)
├── tests/                         # 41 tests: checks, scope, evidence tamper, repo integrity
├── docs/                          # architecture, framework guides, ADRs, runbooks, diagrams
└── .github/workflows/             # compliance-gate (PR) · evidence-collection (quarterly)
```

## Deploying to real AWS

```powershell
cd terraform\envs\prod
copy terraform.tfvars.example terraform.tfvars    # fill in account ids
copy backend.hcl.example backend.hcl
terraform init -backend-config=backend.hcl
terraform plan -out tfplan
terraform show -json tfplan > ..\..\..\plan.json
cd ..\..\..
python -m rlz scan --plan plan.json --html out\live.html   # gate BEFORE apply
terraform -chdir=terraform\envs\prod apply tfplan
```
Prerequisites: an AWS Organization with `security`, `log-archive`, `pay-cde-prod` and `clinical-prod` accounts; an existing Transit Gateway and a Network Firewall inspection VPC (see series #14 *shared services hub*); a signed AWS BAA before any PHI arrives. See [runbooks/onboard-regulated-account.md](docs/runbooks/onboard-regulated-account.md).

## Unified control catalog (summary)

| Layer | Controls | Example |
|---|---|---|
| Preventive | 12 | `RLZ-NET-01` CDE has no internet path: SCP + Terraform + plan check |
| Detective | 6 | `RLZ-DAT-01` Macie hunts for PAN/PHI outside declared scope |
| Responsive | 2 | `RLZ-EVD-01` sealed evidence packs |

Full matrix with forward and reverse indexes: **[docs/crosswalk.md](docs/crosswalk.md)**. Run `python -m rlz crosswalk` to regenerate it.

## Design decisions
- [ADR-0001](docs/adr/0001-unified-control-catalog.md): one catalog instead of three framework-specific programs
- [ADR-0002](docs/adr/0002-cde-in-dedicated-ou-and-account.md): CDE in its own OU and account, not just its own VPC
- [ADR-0003](docs/adr/0003-object-lock-compliance-mode.md): COMPLIANCE mode, not GOVERNANCE, for audit logs
- [ADR-0004](docs/adr/0004-plan-time-policy-engine.md): a plan-time Python engine alongside Config and Security Hub

## Related repos in the series
- #12 Tenancy model for M&A onboarding: acquired companies land in the `Workloads` OU structure
- #13 Break-glass emergency access: the `rlz-breakglass-*` role pattern exempted in every SCP
- #14 Shared services hub: DNS, PKI, logging and identity used by `security-impacting` systems

---
*Control mappings reflect the author's reading of PCI DSS v4.0.1, 45 CFR §164 Subpart C and the AICPA 2017 TSC. Confirm scope and interpretation with your QSA, HIPAA counsel and service auditor. This repo is an accelerator, not a certification.*

MIT License
