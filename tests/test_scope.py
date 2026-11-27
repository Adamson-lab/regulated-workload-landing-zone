import pytest

from rlz.scope import System, calculate, load_topology, to_mermaid


def test_clean_topology(root):
    res = calculate(*load_topology(root / "examples/topology.yaml"))
    assert res.violations == []
    assert {res.pci[s] for s in ("payment-api", "tokenizer", "card-vault-db")} == {"cde"}
    assert res.pci["orders-service"] == "connected-to"
    assert res.pci["identity-center"] == "security-impacting"
    assert res.pci["analytics-lake"] == "out-of-scope"   # two hops, tokens only
    assert res.pci["dev-sandbox"] == "out-of-scope"
    assert res.hipaa["clinical-records"] and not res.hipaa["internet"] and not res.hipaa["payment-api"]


def test_drift_topology_flags_everything(root):
    res = calculate(*load_topology(root / "examples/topology-drift.yaml"))
    joined = "\n".join(res.violations)
    assert "PCI 4.2.1" in joined and "PCI 1.4.1" in joined and "HIPAA 164.312(e)(1)" in joined
    assert "analytics-lake handles CHD" in joined
    assert "fraud-ml holds CHD" in joined
    assert res.pci["analytics-lake"] == "cde"            # scope follows the data
    assert res.pci["dev-sandbox"] == "connected-to"


def test_inspected_untrusted_link_is_allowed():
    systems = {"v": System("v", "vendor"), "c": System("c", "cde", data=["chd"])}
    assert calculate(systems, [("v", "c", {"inspected": True, "encrypted": True})]).violations == []
    assert calculate(systems, [("v", "c", {"encrypted": True})]).violations


def test_unknown_system_rejected():
    with pytest.raises(ValueError):
        calculate({"a": System("a", "cde")}, [("a", "ghost", {})])


def test_mermaid_generated(root):
    m = to_mermaid(calculate(*load_topology(root / "examples/topology-drift.yaml")))
    assert m.startswith("flowchart LR") and "classDef cde" in m and "⚠plaintext" in m
