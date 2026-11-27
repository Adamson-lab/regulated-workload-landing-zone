"""Generate the example Terraform plan JSONs (same shape as `terraform show -json tfplan`).

plan-compliant.json     -> the landing zone as shipped: 0 findings
plan-noncompliant.json  -> realistic drift a team might try to merge: blocked by the gate
"""
import copy
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "examples"


def tags(cls="confidential", scope="shared", owner="platform-security", **extra):
    return {"data-classification": cls, "compliance-scope": scope, "owner": owner, **extra}


def res(addr, values):
    t = addr.split(".")[-2]
    return {"address": addr, "mode": "managed", "type": t, "name": addr.split(".")[-1], "values": values}


def module(name, resources):
    return {"address": f"module.{name}",
            "resources": [res(f"module.{name}.{r[0]}", r[1]) for r in resources]}


POLICY_READONLY = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::payments-artifacts/*"}]})
POLICY_ADMIN = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def compliant():
    org = module("organization", [
        ("aws_organizations_organization.this", {"feature_set": "ALL", "tags": tags()}),
        ("aws_organizations_policy.scp_root_guard", {"name": "deny-root-and-iam-users", "type": "SERVICE_CONTROL_POLICY", "tags": tags()}),
    ])
    logs = module("log_archive", [
        ("aws_kms_key.logs", {"enable_key_rotation": True, "deletion_window_in_days": 30, "tags": tags()}),
        ("aws_s3_bucket.archive", {"bucket": "acme-org-log-archive", "object_lock_enabled": True,
                                   "tags": tags(purpose="log-archive")}),
        ("aws_s3_bucket_object_lock_configuration.archive", {"bucket": "acme-org-log-archive",
            "rule": [{"default_retention": [{"mode": "COMPLIANCE", "days": 2190, "years": None}]}]}),
        ("aws_s3_bucket_server_side_encryption_configuration.archive", {"bucket": "acme-org-log-archive",
            "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:..."}]}]}),
        ("aws_cloudtrail.org", {"name": "org-trail", "is_multi_region_trail": True, "is_organization_trail": True,
                                "enable_log_file_validation": True, "kms_key_id": "arn:aws:kms:eu-west-1:111111111111:key/logs",
                                "tags": tags()}),
    ])
    sec = module("security_tooling", [
        ("aws_guardduty_detector.this", {"enable": True, "tags": tags()}),
        ("aws_securityhub_account.this", {}),
        ("aws_securityhub_standards_subscription.pci", {"standards_arn": "arn:aws:securityhub:eu-west-1::standards/pci-dss/v/4.0.1"}),
        ("aws_securityhub_standards_subscription.fsbp", {"standards_arn": "arn:aws:securityhub:eu-west-1::standards/aws-foundational-security-best-practices/v/1.0.0"}),
        ("aws_inspector2_enabler.this", {"resource_types": ["EC2", "ECR", "LAMBDA"]}),
        ("aws_macie2_account.this", {"status": "ENABLED"}),
    ])
    pci = tags("restricted-pci", "pci-cde", "payments")
    net = module("network_cde", [
        ("aws_vpc.cde", {"cidr_block": "10.40.0.0/16", "tags": {**pci, "Name": "cde"}}),
        ("aws_subnet.app_a", {"cidr_block": "10.40.1.0/24", "map_public_ip_on_launch": False, "tags": pci}),
        ("aws_subnet.data_a", {"cidr_block": "10.40.11.0/24", "map_public_ip_on_launch": False, "tags": pci}),
        ("aws_flow_log.cde", {"traffic_type": "ALL", "tags": {**pci, "vpc": "cde"}}),
        ("aws_security_group.app", {"ingress": [{"from_port": 8443, "to_port": 8443, "protocol": "tcp",
                                                 "cidr_blocks": ["10.40.0.0/16"], "ipv6_cidr_blocks": []}], "tags": pci}),
        ("aws_networkfirewall_firewall.inspection", {"name": "cde-inspection", "tags": pci}),
    ])
    kms = module("kms", [
        ("aws_kms_key.pci", {"enable_key_rotation": True, "deletion_window_in_days": 30, "tags": pci}),
        ("aws_kms_key.phi", {"enable_key_rotation": True, "deletion_window_in_days": 30,
                             "tags": tags("restricted-phi", "hipaa", "clinical")}),
    ])
    wl = module("payments_workload", [
        ("aws_db_instance.cards", {"engine": "postgres", "storage_encrypted": True, "publicly_accessible": False, "tags": pci}),
        ("aws_lb.edge", {"internal": False, "tags": tags("restricted-pci", "pci-connected", "payments")}),
        ("aws_lb_listener.https", {"protocol": "HTTPS", "port": 443, "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                                   "tags": tags("restricted-pci", "pci-connected", "payments")}),
        ("aws_lb_listener.http", {"protocol": "HTTP", "port": 80, "default_action": [{"type": "redirect"}],
                                  "tags": tags("restricted-pci", "pci-connected", "payments")}),
        ("aws_iam_policy.app_read", {"policy": POLICY_READONLY, "tags": pci}),
    ])
    phi = tags("restricted-phi", "hipaa", "clinical")
    hip = module("clinical_workload", [
        ("aws_s3_bucket.records", {"bucket": "acme-clinical-records", "tags": phi}),
        ("aws_s3_bucket_server_side_encryption_configuration.records", {"bucket": "acme-clinical-records",
            "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]}),
        ("aws_dynamodb_table.encounters", {"name": "encounters", "tags": phi}),
        ("aws_lambda_function.ingest", {"function_name": "hl7-ingest", "tags": phi}),
    ])
    bck = module("backup", [
        ("aws_backup_vault.regulated", {"name": "regulated-vault", "tags": tags()}),
        ("aws_backup_vault_lock_configuration.regulated", {"backup_vault_name": "regulated-vault",
                                                           "min_retention_days": 35, "changeable_for_days": 3}),
    ])
    mods = [org, logs, sec, net, kms, wl, hip, bck]
    return {"format_version": "1.2", "terraform_version": "1.9.8",
            "planned_values": {"root_module": {"child_modules": mods}}}


def noncompliant():
    p = copy.deepcopy(compliant())
    mods = {m["address"]: m for m in p["planned_values"]["root_module"]["child_modules"]}

    def find(addr):
        for m in mods.values():
            for r in m["resources"]:
                if r["address"] == addr:
                    return r["values"]
        raise KeyError(addr)

    # 1. "temporary" relaxation of the log archive retention
    find("module.log_archive.aws_s3_bucket_object_lock_configuration.archive")["rule"][0]["default_retention"][0].update(mode="GOVERNANCE", days=90)
    find("module.log_archive.aws_cloudtrail.org")["enable_log_file_validation"] = False
    # 2. someone added an IGW + public subnet to the CDE "for debugging"
    pci = tags("restricted-pci", "pci-cde", "payments")
    net = mods["module.network_cde"]["resources"]
    net.append(res("module.network_cde.aws_internet_gateway.debug", {"tags": pci}))
    net.append(res("module.network_cde.aws_subnet.public_a", {"cidr_block": "10.40.100.0/24", "map_public_ip_on_launch": True, "tags": pci}))
    find("module.network_cde.aws_security_group.app")["ingress"].append(
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []})
    # 3. workload shortcuts
    wl = find("module.payments_workload.aws_db_instance.cards"); wl["storage_encrypted"] = False
    find("module.payments_workload.aws_lb_listener.https")["ssl_policy"] = "ELBSecurityPolicy-2016-08"
    find("module.payments_workload.aws_iam_policy.app_read")["policy"] = POLICY_ADMIN
    mods["module.payments_workload"]["resources"].append(
        res("module.payments_workload.aws_iam_access_key.ci", {"user": "ci-deployer"}))
    find("module.kms.aws_kms_key.pci")["enable_key_rotation"] = False
    # 4. a PHI workload uses a non-eligible service and an untagged bucket
    phi = tags("restricted-phi", "hipaa", "clinical")
    mods["module.clinical_workload"]["resources"].append(
        res("module.clinical_workload.aws_lightsail_instance.reporting", {"name": "phi-reporting", "tags": phi}))
    mods["module.clinical_workload"]["resources"].append(
        res("module.clinical_workload.aws_s3_bucket.exports", {"bucket": "acme-phi-exports", "tags": {"Name": "exports"}}))
    # 5. backup vault lock removed
    mods["module.backup"]["resources"] = [r for r in mods["module.backup"]["resources"]
                                          if r["type"] != "aws_backup_vault_lock_configuration"]
    return p


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    (OUT / "plan-compliant.json").write_text(json.dumps(compliant(), indent=2))
    (OUT / "plan-noncompliant.json").write_text(json.dumps(noncompliant(), indent=2))
    print("examples regenerated")
