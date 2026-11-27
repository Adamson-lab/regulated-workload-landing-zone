# PCI / HIPAA Scope Report

| System | Zone | Account | PCI category | ePHI |
|---|---|---|---|---|
| `analytics-lake` | corp-workloads | data-prod | **cde** |  |
| `card-vault-db` | cde | pay-cde-prod | **cde** |  |
| `fraud-ml` | corp-workloads | data-prod | **cde** |  |
| `inspection-fw` | network-hub | network | **cde** |  |
| `payment-api` | cde | pay-cde-prod | **cde** |  |
| `tokenizer` | cde | pay-cde-prod | **cde** |  |
| `dev-sandbox` | sandbox | sandbox-42 | **connected-to** |  |
| `edge-waf-alb` | dmz | pay-edge | **connected-to** |  |
| `log-archive` | shared-services | log-archive | **security-impacting** |  |
| `clinical-records` | hipaa | clinical-prod | **out-of-scope** | yes |
| `ehr-ingest` | hipaa | clinical-prod | **out-of-scope** | yes |
| `internet` | internet |  | **out-of-scope** |  |
| `orders-service` | corp-workloads | commerce-prod | **out-of-scope** |  |

## Segmentation / scope violations

- ❌ PCI 4.2.1: CHD flow tokenizer -> card-vault-db is not encrypted in transit
- ❌ PCI 12.5.2: analytics-lake handles CHD but is not declared as CDE (scope leak — it is now in scope)
- ❌ PCI 1.4.1: dev-sandbox (sandbox) <-> payment-api (cde) connects untrusted zone to CDE without inspection
- ❌ HIPAA 164.312(e)(1): PHI flow ehr-ingest -> clinical-records is not encrypted in transit
- ❌ PCI 1.2.3: fraud-ml holds CHD but lives in zone 'corp-workloads', not 'cde'

## Scope diagram

```mermaid
flowchart LR
  subgraph z_cde["zone: cde"]
    payment-api["payment-api<br/><small>cde</small>"]:::cde
    tokenizer["tokenizer<br/><small>cde</small>"]:::cde
    card-vault-db["card-vault-db<br/><small>cde</small>"]:::cde
  end
  subgraph z_corp-workloads["zone: corp-workloads"]
    orders-service["orders-service<br/><small>out-of-scope</small>"]:::out_of_scope
    analytics-lake["analytics-lake<br/><small>cde</small>"]:::cde
    fraud-ml["fraud-ml<br/><small>cde</small>"]:::cde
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
    dev-sandbox["dev-sandbox<br/><small>connected-to</small>"]:::connected_to
  end
  subgraph z_shared-services["zone: shared-services"]
    log-archive["log-archive<br/><small>security-impacting</small>"]:::security_impacting
  end
  internet -->|443| edge-waf-alb
  edge-waf-alb -->|443| inspection-fw
  inspection-fw ==>|chd| payment-api
  payment-api ==>|chd| tokenizer
  tokenizer ==>|chd ⚠plaintext| card-vault-db
  card-vault-db ==>|chd| analytics-lake
  dev-sandbox -->|8443| payment-api
  payment-api -->|443| log-archive
  ehr-ingest ==>|phi ⚠plaintext| clinical-records
  classDef cde fill:#7f1d1d,stroke:#fca5a5,color:#fff
  classDef connected_to fill:#9a3412,stroke:#fdba74,color:#fff
  classDef security_impacting fill:#854d0e,stroke:#fde047,color:#fff
  classDef out_of_scope fill:#14532d,stroke:#86efac,color:#fff
```
