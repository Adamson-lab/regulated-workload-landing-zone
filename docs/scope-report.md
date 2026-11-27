# PCI / HIPAA Scope Report

| System | Zone | Account | PCI category | ePHI |
|---|---|---|---|---|
| `card-vault-db` | cde | pay-cde-prod | **cde** |  |
| `inspection-fw` | network-hub | network | **cde** |  |
| `payment-api` | cde | pay-cde-prod | **cde** |  |
| `tokenizer` | cde | pay-cde-prod | **cde** |  |
| `edge-waf-alb` | dmz | pay-edge | **connected-to** |  |
| `orders-service` | corp-workloads | commerce-prod | **connected-to** |  |
| `hsm-kms` | shared-services | security | **security-impacting** |  |
| `identity-center` | shared-services | management | **security-impacting** |  |
| `log-archive` | shared-services | log-archive | **security-impacting** |  |
| `analytics-lake` | corp-workloads | data-prod | **out-of-scope** |  |
| `clinical-records` | hipaa | clinical-prod | **out-of-scope** | yes |
| `dev-sandbox` | sandbox | sandbox-42 | **out-of-scope** |  |
| `ehr-ingest` | hipaa | clinical-prod | **out-of-scope** | yes |
| `internet` | internet |  | **out-of-scope** |  |

## Segmentation / scope violations

- ✅ none

## Scope diagram

```mermaid
flowchart LR
  subgraph z_cde["zone: cde"]
    payment-api["payment-api<br/><small>cde</small>"]:::cde
    tokenizer["tokenizer<br/><small>cde</small>"]:::cde
    card-vault-db["card-vault-db<br/><small>cde</small>"]:::cde
  end
  subgraph z_corp-workloads["zone: corp-workloads"]
    orders-service["orders-service<br/><small>connected-to</small>"]:::connected_to
    analytics-lake["analytics-lake<br/><small>out-of-scope</small>"]:::out_of_scope
  end
  subgraph z_dmz["zone: dmz"]
    edge-waf-alb["edge-waf-alb<br/><small>connected-to</small>"]:::connected_to
  end
  subgraph z_hipaa["zone: hipaa"]
    ehr-ingest["ehr-ingest<br/><small>out-of-scope 🩺PHI</small>"]:::out_of_scope
    clinical-records["clinical-records<br/><small>out-of-scope 🩺PHI</small>"]:::out_of_scope
  end
  subgraph z_internet["zone: internet"]
    internet["internet<br/><small>out-of-scope</small>"]:::out_of_scope
  end
  subgraph z_network-hub["zone: network-hub"]
    inspection-fw["inspection-fw<br/><small>cde</small>"]:::cde
  end
  subgraph z_sandbox["zone: sandbox"]
    dev-sandbox["dev-sandbox<br/><small>out-of-scope</small>"]:::out_of_scope
  end
  subgraph z_shared-services["zone: shared-services"]
    identity-center["identity-center<br/><small>security-impacting</small>"]:::security_impacting
    log-archive["log-archive<br/><small>security-impacting</small>"]:::security_impacting
    hsm-kms["hsm-kms<br/><small>security-impacting</small>"]:::security_impacting
  end
  internet -->|443| edge-waf-alb
  edge-waf-alb -->|443| inspection-fw
  inspection-fw ==>|chd| payment-api
  payment-api ==>|chd| tokenizer
  tokenizer ==>|chd| card-vault-db
  payment-api -->|443| orders-service
  identity-center -->|443| payment-api
  payment-api -->|443| log-archive
  tokenizer -->|443| hsm-kms
  orders-service -->|443| analytics-lake
  internet ==>|phi| ehr-ingest
  ehr-ingest ==>|phi| clinical-records
  clinical-records -->|443| log-archive
  classDef cde fill:#7f1d1d,stroke:#fca5a5,color:#fff
  classDef connected_to fill:#9a3412,stroke:#fdba74,color:#fff
  classDef security_impacting fill:#854d0e,stroke:#fde047,color:#fff
  classDef out_of_scope fill:#14532d,stroke:#86efac,color:#fff
```
