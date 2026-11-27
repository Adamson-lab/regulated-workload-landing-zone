"""Guards that keep the catalog, policies and Terraform in sync."""
import json
import re

import pytest


def test_scps_are_valid_and_under_aws_size_limit(root):
    for p in (root / "policies/scp").glob("*.json"):
        doc = json.loads(p.read_text())
        assert doc["Version"] == "2012-10-17"
        # AWS SCP max size is 5,120 characters (whitespace is counted only if present; minify to check)
        assert len(json.dumps(doc, separators=(",", ":"))) <= 5120, p.name
        for st in doc["Statement"]:
            assert st["Effect"] == "Deny", f"{p.name}: SCPs in this repo are deny-list guardrails"


def test_every_implementation_reference_exists(root, catalog):
    for c in catalog.controls:
        for ref in c.implemented_by:
            kind, name = ref.split(":", 1)
            if kind == "tf":
                assert (root / "terraform/modules" / name / "main.tf").exists(), ref
            elif kind == "scp":
                assert (root / "policies/scp" / f"{name}.json").exists(), ref
            elif kind == "ci":
                assert (root / ".github/workflows/compliance-gate.yml").exists(), ref
            elif kind == "engine":
                assert (root / "engine/rlz" / f"{name}.py").exists(), ref
            else:
                pytest.fail(f"unknown implementation kind {ref}")


def test_scps_referenced_by_org_module_exist(root):
    tf = (root / "terraform/modules/organization/main.tf").read_text()
    names = set(re.findall(r'"([a-z0-9-]+)"', tf.split("root_scps")[1].split("\n")[0]))
    names |= {"cde-no-internet", "hipaa-eligible-services"}
    for n in names:
        assert (root / "policies/scp" / f"{n}.json").exists(), n


def test_terraform_log_retention_matches_catalog(root, catalog):
    want = catalog.by_id()["RLZ-LOG-02"].params["min_retention_days"]
    prod = (root / "terraform/envs/prod/main.tf").read_text()
    assert f"retention_days    = {want}" in prod
