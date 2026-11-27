# HIPAA Security Rule: technical safeguards on AWS

AWS is a Business Associate only for **HIPAA-eligible services**, and only after a
BAA is signed. The main risk is a team quietly using a non-eligible service with
PHI. This repo blocks that at three layers.

```mermaid
flowchart LR
    subgraph L1["① Org — SCP"]
        S["hipaa-eligible-services<br/>Deny NotAction [eligible list]<br/>on HIPAA OU"]
    end
    subgraph L2["② Change — plan gate"]
        C["GOV-HIPAA-ELIGIBLE<br/>resource type vs allowlist<br/>for scope=hipaa / restricted-phi"]
    end
    subgraph L3["③ Runtime — detection"]
        M["Macie custom identifier<br/>MRN + PHI managed identifiers"]
        CF["Config: rlz-hipaa pack"]
    end
    PR["PR adds aws_lightsail_instance<br/>tagged restricted-phi"] --> C -->|"❌ critical · 164.308(b)(1)"| BLOCK["merge blocked"]
    CLI["console click-ops<br/>lightsail:CreateInstances"] --> S -->|AccessDenied| BLOCK2["blocked at API"]
    DRIFT["PHI copied to non-PHI bucket"] --> M --> SH["Security Hub finding → SOC"]
```

## Safeguard map

| §164 | Safeguard | Implementation in this repo |
|---|---|---|
| 308(a)(1)(ii)(A) | Risk analysis | Mandatory `data-classification` tags + Macie discovery = living asset/PHI inventory |
| 308(a)(1)(ii)(D) | Information system activity review | GuardDuty + Security Hub + EventBridge → SOC |
| 308(a)(4) | Information access management | Permission boundary, Identity Center, no IAM users |
| 308(a)(7)(ii)(A)/(B) | Data backup / disaster recovery | Vault-locked AWS Backup, cross-account copy, monthly restore tests |
| 308(b)(1), 314(a)(1) | Business associate contracts | SCP + plan check restrict to BAA-covered services |
| 312(a)(2)(iv) | Encryption/decryption | `alias/rlz-phi` CMK, admin≠user, rotation 365d |
| 312(b) | Audit controls | Org CloudTrail incl. S3 data events, flow logs |
| 312(c)(1) | Integrity | CloudTrail log-file validation, Object Lock, evidence hash chain |
| 312(d) | Person/entity authentication | Federated MFA, `aws:MultiFactorAuthPresent` on auditor role |
| 312(e)(1) | Transmission security | TLS 1.2+ listener policies, `aws:SecureTransport` deny |
| 316(b)(2)(i) | Retain documentation 6 years | Log archive 2190-day COMPLIANCE retention |

## PHI data flow

```mermaid
flowchart LR
    HL7["Hospital HL7/FHIR feed"] -->|mTLS 443| APIGW["API Gateway<br/>(eligible)"]
    APIGW --> L["Lambda hl7-ingest<br/>in VPC"]
    L -->|SSE-KMS alias/rlz-phi| S3[("clinical-records S3<br/>versioned · TLS-only")]
    L --> DDB[("encounters DynamoDB<br/>KMS")]
    S3 -->|Macie scan| MAC["PHI discovery"]
    S3 & DDB -->|backup=regulated| VAULT[("vault lock")]
    S3 & DDB -.->|data events| TRAIL["Org trail → WORM"]
    style S3 fill:#1e3a8a,color:#fff
    style DDB fill:#1e3a8a,color:#fff
```

> The BAA, workforce training, sanctions policy and the other administrative
> safeguards are organizational controls. This repo provides the technical
> evidence for them but does not replace them.
