# Runbook: suspected CDE segmentation breach

**Triggers:** a Security Hub CRITICAL finding on a `pay-cde-*` account (e.g. `EC2.2`,
`EC2.9`, a GuardDuty `UnauthorizedAccess:*` finding), a Config rule
`subnet-auto-assign-public-ip-disabled` turning NON_COMPLIANT, or `rlz scope --strict` failing on main.

**PCI references:** 12.10.1 (incident response plan), 12.10.5 (alerts from security monitoring), 1.4.1.

```mermaid
flowchart TB
    A["Alert: rlz-soc-critical"] --> B{"Internet path<br/>into CDE confirmed?"}
    B -->|no| C["Triage as normal finding<br/>ticket + owner + SLA"]
    B -->|yes| D["① Contain: break-glass role (#13)<br/>detach IGW · remove 0.0.0.0/0 rule<br/>isolate ENI with quarantine SG"]
    D --> E["② Preserve: snapshot EBS · export flow logs<br/>for window · CloudTrail Lake query"]
    E --> F{"Evidence of CHD<br/>access/exfil?"}
    F -->|yes| G["③ Invoke IR plan: notify acquirer/brands<br/>engage PFI · legal · exec"]
    F -->|no| H["③ Root cause: how did SCP/gate miss it?<br/>(break-glass misuse? SCP exemption?)"]
    G & H --> I["④ Fix forward via PR → compliance-gate<br/>add regression test to tests/"]
    I --> J["⑤ Seal evidence pack with --attach<br/>incident timeline + exports"]
    style D fill:#7f1d1d,color:#fff
```

## Useful queries

```sql
-- CloudTrail Lake: who created internet paths in CDE accounts (last 7 days)
SELECT eventTime, userIdentity.arn, eventName, recipientAccountId, sourceIPAddress
FROM <event_data_store_id>
WHERE eventName IN ('CreateInternetGateway','AttachInternetGateway','AllocateAddress',
                    'AuthorizeSecurityGroupIngress','ModifySubnetAttribute')
  AND recipientAccountId = '333333333333'
  AND eventTime > date_add('day', -7, now())
ORDER BY eventTime DESC;
```

```powershell
# Was the SCP bypassed? Break-glass role usage
aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=rlz-breakglass-admin --max-results 50
```
