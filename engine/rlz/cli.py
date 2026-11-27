"""rlz command line.

  python -m rlz scan      --plan plan.json [--sarif out.sarif] [--md out.md] [--html out.html]
  python -m rlz scope     --topology examples/topology.yaml [--md out.md]
  python -m rlz crosswalk [--out docs/crosswalk.md]
  python -m rlz evidence  --plan plan.json --topology t.yaml --out evidence/2026-Q4
  python -m rlz verify    evidence/2026-Q4
  python -m rlz demo      (runs everything against the bundled examples into ./out)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import report
from .catalog import load_catalog
from .checks import run_checks
from .evidence import build_pack, verify_pack
from .plan import load_plan
from .scope import calculate, load_topology, to_markdown

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG = ROOT / "controls" / "catalog.yaml"


def _write(path, text):
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")
        print(f"  wrote {path}")


def cmd_scan(a) -> int:
    cat = load_catalog(a.catalog)
    findings = run_checks(load_plan(a.plan), cat)
    _write(a.json, report.to_json(findings))
    _write(a.sarif, json.dumps(report.to_sarif(findings, a.plan), indent=2))
    _write(a.md, report.to_markdown(cat, findings))
    _write(a.html, report.to_html(cat, findings, title=f"Compliance posture — {Path(a.plan).name}"))
    print(report.to_markdown(cat, findings))
    blocking = [f for f in findings if f.severity in a.fail_on.split(",")]
    return 1 if blocking else 0


def cmd_scope(a) -> int:
    res = calculate(*load_topology(a.topology))
    md = to_markdown(res)
    _write(a.md, md)
    print(md)
    return 1 if (res.violations and a.strict) else 0


def cmd_crosswalk(a) -> int:
    md = report.crosswalk_markdown(load_catalog(a.catalog))
    _write(a.out, md)
    if not a.out:
        print(md)
    return 0


def cmd_evidence(a) -> int:
    cat = load_catalog(a.catalog)
    out = Path(a.out)
    work = out.parent / (out.name + ".work")
    work.mkdir(parents=True, exist_ok=True)
    findings = run_checks(load_plan(a.plan), cat)
    (work / "scan.json").write_text(report.to_json(findings), encoding="utf-8")
    (work / "posture.json").write_text(json.dumps(report.posture(cat, findings), indent=2), encoding="utf-8")
    (work / "crosswalk.md").write_text(report.crosswalk_markdown(cat), encoding="utf-8")
    artifacts = {"scan/findings.json": work / "scan.json", "scan/posture.json": work / "posture.json",
                 "governance/crosswalk.md": work / "crosswalk.md", "governance/catalog.yaml": Path(a.catalog),
                 "change/terraform-plan.json": Path(a.plan)}
    cmap = {"scan/findings.json": [c.id for c in cat.controls if c.checks],
            "scan/posture.json": ["RLZ-EVD-01"], "governance/crosswalk.md": ["RLZ-EVD-01"],
            "governance/catalog.yaml": ["RLZ-EVD-01"], "change/terraform-plan.json": ["RLZ-CHG-01"]}
    if a.topology:
        res = calculate(*load_topology(a.topology))
        (work / "scope.md").write_text(to_markdown(res), encoding="utf-8")
        artifacts["scope/scope-report.md"] = work / "scope.md"
        artifacts["scope/topology.yaml"] = Path(a.topology)
        cmap["scope/scope-report.md"] = ["RLZ-DAT-01", "RLZ-NET-01"]
        cmap["scope/topology.yaml"] = ["RLZ-GOV-02"]
    for extra in a.attach or []:
        p = Path(extra)
        artifacts[f"attached/{p.name}"] = p
    m = build_pack(out, artifacts, cmap, meta={"period": a.period, "findings": len(findings)})
    for p in work.iterdir():
        p.unlink()
    work.rmdir()
    print(f"Evidence pack sealed: {out}  seal={m['seal'][:16]}…  ({len(m['entries'])} artifacts)")
    return 0


def cmd_verify(a) -> int:
    problems = verify_pack(a.pack)
    if problems:
        print("❌ evidence pack FAILED verification:")
        for p in problems:
            print("  -", p)
        return 2
    print(f"✅ evidence pack intact: {a.pack}")
    return 0


def cmd_demo(a) -> int:
    ex, out = ROOT / "examples", Path(a.out)
    cat = load_catalog(a.catalog)
    res = calculate(*load_topology(ex / "topology.yaml"))
    for name in ("plan-compliant", "plan-noncompliant"):
        f = run_checks(load_plan(ex / f"{name}.json"), cat)
        _write(out / f"{name}.md", report.to_markdown(cat, f))
        _write(out / f"{name}.sarif", json.dumps(report.to_sarif(f, f"examples/{name}.json"), indent=2))
        _write(out / f"{name}.html", report.to_html(cat, f, scope=res, title=f"Compliance posture — {name}"))
        print(f"{name}: {len(f)} findings")
    _write(out / "scope.md", to_markdown(res))
    _write(out / "crosswalk.md", report.crosswalk_markdown(cat))
    ns = argparse.Namespace(catalog=a.catalog, plan=str(ex / "plan-compliant.json"), topology=str(ex / "topology.yaml"),
                            out=str(out / "evidence-pack"), period="demo", attach=[])
    cmd_evidence(ns)
    return cmd_verify(argparse.Namespace(pack=str(out / "evidence-pack")))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="rlz", description="Regulated Landing Zone compliance engine")
    ap.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="evaluate a terraform plan JSON")
    s.add_argument("--plan", required=True)
    s.add_argument("--json"); s.add_argument("--sarif"); s.add_argument("--md"); s.add_argument("--html")
    s.add_argument("--fail-on", default="critical,high")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("scope", help="calculate PCI/HIPAA scope from topology")
    s.add_argument("--topology", required=True); s.add_argument("--md"); s.add_argument("--strict", action="store_true")
    s.set_defaults(fn=cmd_scope)

    s = sub.add_parser("crosswalk", help="generate the framework crosswalk")
    s.add_argument("--out"); s.set_defaults(fn=cmd_crosswalk)

    s = sub.add_parser("evidence", help="build a sealed evidence pack")
    s.add_argument("--plan", required=True); s.add_argument("--topology"); s.add_argument("--out", required=True)
    s.add_argument("--period", default=""); s.add_argument("--attach", nargs="*")
    s.set_defaults(fn=cmd_evidence)

    s = sub.add_parser("verify", help="verify an evidence pack's hash chain")
    s.add_argument("pack"); s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("demo", help="run end-to-end against bundled examples")
    s.add_argument("--out", default="out"); s.set_defaults(fn=cmd_demo)

    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # emoji-safe on Windows PowerShell
    return a.fn(a)
