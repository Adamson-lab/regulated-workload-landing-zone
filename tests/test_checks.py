import json

import pytest

from conftest import PCI, TAGS, make
from rlz.checks import run_checks
from rlz.plan import load_plan


def ids(findings):
    return {f.check_id for f in findings}


def test_compliant_plan_has_zero_findings(root, catalog):
    assert run_checks(load_plan(root / "examples/plan-compliant.json"), catalog) == []


def test_noncompliant_plan_is_blocked(root, catalog):
    f = run_checks(load_plan(root / "examples/plan-noncompliant.json"), catalog)
    expected = {"GOV-HIPAA-ELIGIBLE", "IAM-NO-WILDCARD-ADMIN", "LOG-ARCHIVE-OBJECT-LOCK", "LOG-TRAIL-ORG-MULTIREGION",
                "NET-CDE-NO-IGW", "NET-CDE-NO-PUBLIC-IP", "BCK-VAULT-LOCK", "ENC-RDS", "ENC-S3-KMS",
                "IAM-NO-USER-KEYS", "NET-SG-NO-OPEN-INGRESS", "TLS-LISTENER-POLICY", "ENC-KMS-ROTATION",
                "GOV-MANDATORY-TAGS"}
    assert expected <= ids(f)
    assert all(x.control_id and x.frameworks for x in f), "every finding must trace to framework clauses"
    assert f[0].severity == "critical"  # sorted by severity


def test_findings_carry_crosswalk(catalog):
    f = run_checks([make("aws_kms_key", {"enable_key_rotation": False, "tags": TAGS})], catalog, only=["ENC-KMS-ROTATION"])
    assert f[0].control_id == "RLZ-ENC-02"
    assert "3.7.4" in f[0].frameworks["pci"] and f[0].frameworks["soc2"] == ["CC6.1"]


@pytest.mark.parametrize("ingress,scope,bad", [
    ({"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}, "pci-connected", False),
    ({"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}, "pci-cde", True),
    ({"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}, "shared", True),
    ({"from_port": 3389, "to_port": 3389, "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}, "shared", True),
    ({"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}, "shared", False),
])
def test_security_group_ingress(catalog, ingress, scope, bad):
    sg = make("aws_security_group", {"ingress": [ingress], "tags": {**TAGS, "compliance-scope": scope}})
    assert bool(run_checks([sg], catalog, only=["NET-SG-NO-OPEN-INGRESS"])) is bad


def test_wildcard_admin_detected_in_list_form(catalog):
    pol = json.dumps({"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]})
    assert run_checks([make("aws_iam_role_policy", {"policy": pol})], catalog, only=["IAM-NO-WILDCARD-ADMIN"])


def test_deny_wildcard_is_fine(catalog):
    pol = json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    assert not run_checks([make("aws_iam_policy", {"policy": pol, "tags": TAGS})], catalog, only=["IAM-NO-WILDCARD-ADMIN"])


def test_object_lock_years_count_toward_retention(catalog):
    rs = [make("aws_s3_bucket", {"bucket": "b", "object_lock_enabled": True, "tags": {**TAGS, "purpose": "log-archive"}}),
          make("aws_s3_bucket_object_lock_configuration", {"bucket": "b", "rule": [{"default_retention": [{"mode": "COMPLIANCE", "years": 7}]}]})]
    assert not run_checks(rs, catalog, only=["LOG-ARCHIVE-OBJECT-LOCK"])


def test_archive_without_object_lock(catalog):
    rs = [make("aws_s3_bucket", {"bucket": "b", "object_lock_enabled": False, "tags": {**TAGS, "purpose": "log-archive"}})]
    f = run_checks(rs, catalog, only=["LOG-ARCHIVE-OBJECT-LOCK"])
    assert "without Object Lock" in f[0].message


def test_s3_sse_s3_not_enough(catalog):
    rs = [make("aws_s3_bucket", {"bucket": "b", "tags": TAGS}),
          make("aws_s3_bucket_server_side_encryption_configuration",
               {"bucket": "b", "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]})]
    assert "customer-managed KMS" in run_checks(rs, catalog, only=["ENC-S3-KMS"])[0].message


def test_http_listener_needs_redirect(catalog):
    lst = make("aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "forward"}]})
    assert run_checks([lst], catalog, only=["TLS-LISTENER-POLICY"])


def test_cde_instance_public_ip(catalog):
    i = make("aws_instance", {"associate_public_ip_address": True, "tags": PCI})
    assert run_checks([i], catalog, only=["NET-CDE-NO-PUBLIC-IP"])


def test_vpc_without_flow_logs(catalog):
    v = make("aws_vpc", {"tags": {**TAGS, "Name": "orphan"}})
    assert run_checks([v], catalog, only=["NET-FLOW-LOGS"])


def test_bad_classification_value(catalog):
    r = make("aws_sqs_queue", {"tags": {**TAGS, "data-classification": "secret-ish"}})
    assert "Unknown data-classification" in run_checks([r], catalog, only=["GOV-MANDATORY-TAGS"])[0].message


def test_security_hub_without_pci_standard(catalog):
    rs = [make("aws_securityhub_account", {}),
          make("aws_securityhub_standards_subscription", {"standards_arn": "arn:...:standards/cis-aws-foundations-benchmark/v/1.4.0"})]
    assert run_checks(rs, catalog, only=["DET-SECURITYHUB-PCI"])
