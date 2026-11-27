import json

from rlz import report
from rlz.checks import run_checks
from rlz.cli import main
from rlz.evidence import build_pack, verify_pack
from rlz.plan import load_plan


def _pack(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("alpha"); b.write_text("beta")
    build_pack(tmp_path / "pack", {"x/a.txt": a, "b.txt": b}, {"b.txt": ["RLZ-EVD-01"]})
    return tmp_path / "pack"


def test_pack_verifies(tmp_path):
    assert verify_pack(_pack(tmp_path)) == []


def test_tampered_artifact_detected(tmp_path):
    p = _pack(tmp_path)
    (p / "artifacts/x/a.txt").write_text("ALPHA")
    assert any("content altered" in x for x in verify_pack(p))


def test_injected_artifact_detected(tmp_path):
    p = _pack(tmp_path)
    (p / "artifacts/evil.txt").write_text("backdated evidence")
    assert any("injected" in x for x in verify_pack(p))


def test_manifest_rewrite_breaks_seal(tmp_path):
    p = _pack(tmp_path)
    m = json.loads((p / "manifest.json").read_text())
    m["entries"].reverse()
    (p / "manifest.json").write_text(json.dumps(m))
    assert verify_pack(p)


def test_sarif_shape(root, catalog):
    f = run_checks(load_plan(root / "examples/plan-noncompliant.json"), catalog)
    s = report.to_sarif(f)
    assert s["version"] == "2.1.0" and len(s["runs"][0]["results"]) == len(f)
    assert {r["level"] for r in s["runs"][0]["results"]} <= {"error", "warning", "note"}


def test_posture_and_html(root, catalog):
    f = run_checks(load_plan(root / "examples/plan-noncompliant.json"), catalog)
    p = report.posture(catalog, f)
    assert all(0 <= v["passing_pct"] < 100 for v in p.values())
    assert "<html" in report.to_html(catalog, f)
    assert report.posture(catalog, [])["pci"]["passing_pct"] == 100.0


def test_crosswalk_contains_every_control(catalog):
    md = report.crosswalk_markdown(catalog)
    assert all(c.id in md for c in catalog.controls)


def test_cli_exit_codes(root):
    assert main(["scan", "--plan", str(root / "examples/plan-compliant.json")]) == 0
    assert main(["scan", "--plan", str(root / "examples/plan-noncompliant.json")]) == 1
    assert main(["scope", "--strict", "--topology", str(root / "examples/topology-drift.yaml")]) == 1


def test_cli_demo(tmp_path):
    assert main(["demo", "--out", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out/evidence-pack/manifest.json").exists()
