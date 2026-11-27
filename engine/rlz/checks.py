"""Plan-time compliance checks.

Every check is bound to a control in controls/catalog.yaml, so each finding
is traceable to PCI DSS / HIPAA / SOC 2 clauses automatically.
A check yields Finding objects; absence of findings == pass.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Callable, Iterator

from .plan import Resource, by_type

CHECKS: dict[str, "Check"] = {}

TAGGABLE_SKIP = {  # resources that carry tags but are not inventory items
    "aws_iam_policy_attachment", "aws_s3_bucket_policy",
}
REQUIRED_TAGS = ("data-classification", "compliance-scope", "owner")
ALLOWED_CLASSIFICATIONS = {"public", "internal", "confidential", "restricted-pci", "restricted-phi"}
STRONG_TLS_POLICIES = {
    "ELBSecurityPolicy-TLS13-1-2-2021-06",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
    "ELBSecurityPolicy-TLS13-1-3-2021-06",
    "ELBSecurityPolicy-FS-1-2-Res-2020-10",
    "ELBSecurityPolicy-TLS-1-2-Ext-2018-06",
}
# Subset of AWS HIPAA-eligible services expressed as Terraform type prefixes.
HIPAA_ELIGIBLE_PREFIXES = (
    "aws_s3_", "aws_kms_", "aws_db_", "aws_rds_", "aws_dynamodb_", "aws_ec2_", "aws_instance",
    "aws_ebs_", "aws_lb", "aws_alb", "aws_ecs_", "aws_eks_", "aws_lambda_", "aws_sqs_", "aws_sns_",
    "aws_cloudwatch_", "aws_cloudtrail", "aws_iam_", "aws_vpc", "aws_subnet", "aws_route",
    "aws_security_group", "aws_nat_gateway", "aws_flow_log", "aws_backup_", "aws_secretsmanager_",
    "aws_kinesis_", "aws_api_gateway_", "aws_apigatewayv2_", "aws_efs_", "aws_elasticache_",
    "aws_wafv2_", "aws_acm_", "aws_networkfirewall_", "aws_guardduty_", "aws_config_",
    "aws_healthlake_", "aws_ecr_", "aws_sfn_", "aws_glue_", "aws_athena_", "aws_ssm_",
)


@dataclass
class Finding:
    check_id: str
    address: str
    message: str
    severity: str
    control_id: str = ""
    frameworks: dict = field(default_factory=dict)


@dataclass
class Check:
    id: str
    severity: str
    title: str
    fn: Callable[[list[Resource]], Iterator[tuple[str, str]]]


def check(id: str, severity: str, title: str):
    def deco(fn):
        CHECKS[id] = Check(id, severity, title, fn)
        return fn
    return deco


def _bucket_name(r: Resource) -> str:
    return r.values.get("bucket") or r.name


def _policy_doc(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw or "{}")
    except (TypeError, json.JSONDecodeError):
        return {}


def _as_list(x):
    return x if isinstance(x, list) else [x]


# ---------------------------------------------------------------- IAM
@check("IAM-NO-USER-KEYS", "high", "No IAM users with long-lived access keys")
def _iam_keys(rs):
    for r in by_type(rs, "aws_iam_access_key"):
        yield r.address, "Long-lived IAM access key; use IAM Identity Center / roles (PCI 8.6.1)"
    for r in by_type(rs, "aws_iam_user_login_profile"):
        yield r.address, "IAM user console login; federate humans through IAM Identity Center"


@check("IAM-NO-WILDCARD-ADMIN", "critical", "No Action:* on Resource:* policies")
def _iam_wildcard(rs):
    for r in by_type(rs, "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        doc = _policy_doc(r.values.get("policy"))
        for st in _as_list(doc.get("Statement", [])):
            if st.get("Effect") != "Allow":
                continue
            if "*" in _as_list(st.get("Action", [])) and "*" in _as_list(st.get("Resource", [])):
                yield r.address, "Policy grants Action:* on Resource:* (full admin)"


# ---------------------------------------------------------------- Logging
@check("LOG-TRAIL-ORG-MULTIREGION", "critical", "Org trail is multi-region with log validation")
def _trail(rs):
    trails = by_type(rs, "aws_cloudtrail")
    if not trails:
        return
    for t in trails:
        v = t.values
        for attr, msg in [("is_multi_region_trail", "not multi-region"),
                          ("enable_log_file_validation", "log file validation disabled"),
                          ("is_organization_trail", "not an organization trail")]:
            if not v.get(attr):
                yield t.address, f"CloudTrail {msg}"
        if not v.get("kms_key_id"):
            yield t.address, "CloudTrail logs not encrypted with a CMK"


@check("LOG-ARCHIVE-OBJECT-LOCK", "critical", "Log archive is WORM with regulated retention")
def _object_lock(rs, min_days: int = 2190):
    locks = {_bucket_name(r): r for r in by_type(rs, "aws_s3_bucket_object_lock_configuration")}
    for b in by_type(rs, "aws_s3_bucket"):
        if b.tags.get("purpose") != "log-archive":
            continue
        name = _bucket_name(b)
        if not b.values.get("object_lock_enabled"):
            yield b.address, "Log archive bucket created without Object Lock"
            continue
        lock = locks.get(name)
        if not lock:
            yield b.address, "No object lock configuration / default retention"
            continue
        rule = (lock.values.get("rule") or [{}])[0]
        ret = (rule.get("default_retention") or [{}])[0]
        days = (ret.get("days") or 0) + 365 * (ret.get("years") or 0)
        if ret.get("mode") != "COMPLIANCE":
            yield lock.address, f"Retention mode {ret.get('mode')!r}; COMPLIANCE required (GOVERNANCE can be bypassed)"
        if days < min_days:
            yield lock.address, f"Retention {days}d below required {min_days}d"


# ---------------------------------------------------------------- Encryption
@check("ENC-S3-KMS", "high", "S3 buckets encrypted with SSE-KMS")
def _s3_kms(rs):
    sse = {}
    for r in by_type(rs, "aws_s3_bucket_server_side_encryption_configuration"):
        rule = (r.values.get("rule") or [{}])[0]
        d = (rule.get("apply_server_side_encryption_by_default") or [{}])[0]
        sse[_bucket_name(r)] = d.get("sse_algorithm")
    for b in by_type(rs, "aws_s3_bucket"):
        alg = sse.get(_bucket_name(b))
        if alg is None:
            yield b.address, "No server-side encryption configuration"
        elif alg not in ("aws:kms", "aws:kms:dsse"):
            yield b.address, f"Encrypted with {alg}; customer-managed KMS required"


@check("ENC-RDS", "high", "RDS storage encrypted")
def _rds(rs):
    for r in by_type(rs, "aws_db_instance", "aws_rds_cluster"):
        if not r.values.get("storage_encrypted"):
            yield r.address, "Database storage not encrypted"
        if r.values.get("publicly_accessible"):
            yield r.address, "Database is publicly accessible"


@check("ENC-EBS", "high", "EBS volumes encrypted")
def _ebs(rs):
    for r in by_type(rs, "aws_ebs_volume"):
        if not r.values.get("encrypted"):
            yield r.address, "EBS volume not encrypted"
    for r in by_type(rs, "aws_ebs_encryption_by_default"):
        if not r.values.get("enabled", True):
            yield r.address, "EBS default encryption disabled"


@check("ENC-KMS-ROTATION", "medium", "KMS keys rotate automatically")
def _kms(rs):
    for r in by_type(rs, "aws_kms_key"):
        if not r.values.get("enable_key_rotation"):
            yield r.address, "KMS key rotation disabled (PCI 3.7.4 cryptoperiod)"
        if (r.values.get("deletion_window_in_days") or 30) < 30:
            yield r.address, "Deletion window < 30 days"


@check("TLS-LISTENER-POLICY", "high", "Load balancer listeners enforce TLS 1.2+")
def _tls(rs):
    for r in by_type(rs, "aws_lb_listener", "aws_alb_listener"):
        v = r.values
        proto = v.get("protocol")
        if proto in ("HTTPS", "TLS"):
            if v.get("ssl_policy") not in STRONG_TLS_POLICIES:
                yield r.address, f"Weak TLS policy {v.get('ssl_policy')!r}"
        elif proto == "HTTP":
            actions = v.get("default_action") or []
            if not any(a.get("type") == "redirect" for a in actions):
                yield r.address, "Plain HTTP listener without HTTPS redirect"


# ---------------------------------------------------------------- Network
@check("NET-CDE-NO-IGW", "critical", "No internet gateway in the CDE")
def _cde_igw(rs):
    for r in by_type(rs, "aws_internet_gateway", "aws_egress_only_internet_gateway"):
        if r.scope == "pci-cde":
            yield r.address, "Internet gateway attached inside PCI CDE (segmentation breach)"


@check("NET-CDE-NO-PUBLIC-IP", "critical", "No public IPs in the CDE")
def _cde_pub(rs):
    for r in by_type(rs, "aws_subnet"):
        if r.scope == "pci-cde" and r.values.get("map_public_ip_on_launch"):
            yield r.address, "CDE subnet auto-assigns public IPs"
    for r in by_type(rs, "aws_instance"):
        if r.scope == "pci-cde" and r.values.get("associate_public_ip_address"):
            yield r.address, "CDE instance has a public IP"
    for r in by_type(rs, "aws_eip"):
        if r.scope == "pci-cde":
            yield r.address, "Elastic IP allocated in CDE"


def _open_cidr(rule: dict) -> bool:
    return "0.0.0.0/0" in (rule.get("cidr_blocks") or []) or "::/0" in (rule.get("ipv6_cidr_blocks") or [])


@check("NET-SG-NO-OPEN-INGRESS", "high", "No 0.0.0.0/0 ingress except HTTPS on edge")
def _sg(rs):
    for r in by_type(rs, "aws_security_group"):
        for rule in r.values.get("ingress") or []:
            if _open_cidr(rule) and not (rule.get("from_port") == 443 == rule.get("to_port") and r.scope != "pci-cde"):
                yield r.address, f"Open ingress 0.0.0.0/0 on ports {rule.get('from_port')}-{rule.get('to_port')}"
    for r in by_type(rs, "aws_vpc_security_group_ingress_rule"):
        v = r.values
        if v.get("cidr_ipv4") == "0.0.0.0/0" or v.get("cidr_ipv6") == "::/0":
            if not (v.get("from_port") == 443 == v.get("to_port") and r.scope != "pci-cde"):
                yield r.address, f"Open ingress on ports {v.get('from_port')}-{v.get('to_port')}"


@check("NET-FLOW-LOGS", "medium", "Every VPC has flow logs")
def _flow(rs):
    vpcs = by_type(rs, "aws_vpc")
    logged = {r.values.get("vpc_id") for r in by_type(rs, "aws_flow_log")}
    logged_names = {r.tags.get("vpc") for r in by_type(rs, "aws_flow_log")}
    for v in vpcs:
        name = v.tags.get("Name")
        if v.values.get("id") not in logged and name not in logged_names:
            yield v.address, "VPC without flow logs"


# ---------------------------------------------------------------- Detection
def _require(rs, rtype, msg, cond=lambda r: True):
    found = [r for r in by_type(rs, rtype) if cond(r)]
    if not found:
        yield "(plan)", msg


@check("DET-GUARDDUTY", "high", "GuardDuty enabled")
def _gd(rs):
    if by_type(rs, "aws_organizations_organization") or by_type(rs, "aws_guardduty_detector"):
        yield from _require(rs, "aws_guardduty_detector", "GuardDuty detector not deployed",
                            lambda r: r.values.get("enable", True))


@check("DET-SECURITYHUB-PCI", "medium", "Security Hub with PCI DSS standard")
def _sh(rs):
    if by_type(rs, "aws_securityhub_account"):
        yield from _require(rs, "aws_securityhub_standards_subscription",
                            "Security Hub enabled without PCI DSS standard",
                            lambda r: "pci-dss" in (r.values.get("standards_arn") or ""))


@check("VUL-INSPECTOR", "medium", "Inspector v2 enabled for EC2/ECR/Lambda")
def _insp(rs):
    if by_type(rs, "aws_securityhub_account"):
        yield from _require(rs, "aws_inspector2_enabler", "Inspector v2 not enabled")


@check("DAT-MACIE", "medium", "Macie enabled for PAN/PHI discovery")
def _macie(rs):
    if by_type(rs, "aws_securityhub_account"):
        yield from _require(rs, "aws_macie2_account", "Macie not enabled",
                            lambda r: r.values.get("status", "ENABLED") == "ENABLED")


# ---------------------------------------------------------------- Backup
@check("BCK-VAULT-LOCK", "high", "Backup vaults are locked")
def _vault(rs):
    locked = {r.values.get("backup_vault_name") for r in by_type(rs, "aws_backup_vault_lock_configuration")}
    for v in by_type(rs, "aws_backup_vault"):
        if v.values.get("name") not in locked:
            yield v.address, "Backup vault has no vault lock (deletable by compromised admin)"


# ---------------------------------------------------------------- Governance
@check("GOV-MANDATORY-TAGS", "medium", "Mandatory classification tags present")
def _tags(rs):
    for r in rs:
        if r.type in TAGGABLE_SKIP or ("tags" not in r.values and "tags_all" not in r.values):
            continue
        t = r.tags
        missing = [k for k in REQUIRED_TAGS if not t.get(k)]
        if missing:
            yield r.address, f"Missing tags: {', '.join(missing)}"
        elif t["data-classification"] not in ALLOWED_CLASSIFICATIONS:
            yield r.address, f"Unknown data-classification {t['data-classification']!r}"


@check("GOV-HIPAA-ELIGIBLE", "critical", "Only HIPAA-eligible services handle PHI")
def _hipaa(rs):
    for r in rs:
        if r.scope == "hipaa" or r.tags.get("data-classification") == "restricted-phi":
            if not r.type.startswith(HIPAA_ELIGIBLE_PREFIXES):
                yield r.address, f"{r.type} is not on the HIPAA-eligible allowlist (no BAA coverage)"


def run_checks(resources: list[Resource], catalog=None, only: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for cid, chk in CHECKS.items():
        if only and cid not in only:
            continue
        control = catalog.control_for_check(cid) if catalog else None
        kwargs = {}
        if cid == "LOG-ARCHIVE-OBJECT-LOCK" and control and control.params.get("min_retention_days"):
            kwargs["min_days"] = control.params["min_retention_days"]
        for address, msg in chk.fn(resources, **kwargs):
            findings.append(Finding(
                check_id=cid, address=address, message=msg, severity=chk.severity,
                control_id=control.id if control else "",
                frameworks={fw: control.clauses(fw) for fw in ("pci", "hipaa", "soc2")} if control else {},
            ))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: (order[f.severity], f.check_id, f.address))
