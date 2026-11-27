"""PCI DSS / HIPAA scope calculator.

Implements the PCI SSC "Guidance for PCI DSS Scoping and Network
Segmentation" categories against a declared system topology:

  CDE                — stores, processes or transmits cardholder data (CHD)
  connected-to       — any direct connection to a CDE system
  security-impacting — provides security services to the CDE (identity, logging, DNS, PKI)
  out-of-scope       — no connectivity to CDE (segmented)

It also derives HIPAA ePHI scope and flags segmentation violations
(e.g. a sandbox talking to the CDE, or CDE traffic bypassing inspection).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

UNTRUSTED_ZONES = {"sandbox", "internet", "vendor"}


@dataclass
class System:
    id: str
    zone: str
    data: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)  # security services it provides
    account: str = ""


@dataclass
class ScopeResult:
    pci: dict[str, str]
    hipaa: dict[str, bool]
    violations: list[str]
    edges: list[tuple[str, str, dict]]
    systems: dict[str, System]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for v in self.pci.values():
            out[v] = out.get(v, 0) + 1
        return out


def load_topology(path: str | Path):
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    systems = {s["id"]: System(**s) for s in data["systems"]}
    edges = []
    for c in data.get("connections", []):
        meta = {k: v for k, v in c.items() if k not in ("from", "to")}
        edges.append((c["from"], c["to"], meta))
    return systems, edges


def calculate(systems: dict[str, System], edges) -> ScopeResult:
    for a, b, _ in edges:
        for n in (a, b):
            if n not in systems:
                raise ValueError(f"connection references unknown system {n!r}")

    pci: dict[str, str] = {}
    declared_cde = {s.id for s in systems.values() if "chd" in s.data}
    # Scope follows the data: anything that receives a CHD flow is CDE, declared or not.
    cde = set(declared_cde)
    for a, b, meta in edges:
        if "chd" in meta.get("carries", []):
            cde.update((a, b))
    for sid in cde:
        pci[sid] = "cde"

    neighbours: dict[str, set[str]] = {s: set() for s in systems}
    for a, b, _ in edges:
        neighbours[a].add(b)
        neighbours[b].add(a)

    for sid, s in systems.items():
        if sid in pci:
            continue
        touches_cde = bool(neighbours[sid] & cde)
        if touches_cde and s.services:
            pci[sid] = "security-impacting"
        elif touches_cde:
            pci[sid] = "connected-to"
        else:
            pci[sid] = "out-of-scope"

    # ePHI: stores PHI, or receives a flow that carries PHI
    hipaa = {sid: "phi" in s.data for sid, s in systems.items()}
    for a, b, meta in edges:
        if "phi" in meta.get("carries", []):
            for n in (a, b):
                if systems[n].zone not in UNTRUSTED_ZONES:
                    hipaa[n] = True

    violations = []
    for a, b, meta in edges:
        za, zb = systems[a].zone, systems[b].zone
        if (a in cde or b in cde) and (za in UNTRUSTED_ZONES or zb in UNTRUSTED_ZONES) and not meta.get("inspected"):
            violations.append(f"PCI 1.4.1: {a} ({za}) <-> {b} ({zb}) connects untrusted zone to CDE without inspection")
        if "chd" in meta.get("carries", []) and not meta.get("encrypted"):
            violations.append(f"PCI 4.2.1: CHD flow {a} -> {b} is not encrypted in transit")
        if "phi" in meta.get("carries", []) and not meta.get("encrypted"):
            violations.append(f"HIPAA 164.312(e)(1): PHI flow {a} -> {b} is not encrypted in transit")
        for n in (a, b):
            if "chd" in meta.get("carries", []) and n not in declared_cde and systems[n].zone not in ("network-hub",):
                violations.append(f"PCI 12.5.2: {n} handles CHD but is not declared as CDE (scope leak — it is now in scope)")
    for sid in sorted(declared_cde):
        if systems[sid].zone != "cde":
            violations.append(f"PCI 1.2.3: {sid} holds CHD but lives in zone {systems[sid].zone!r}, not 'cde'")

    return ScopeResult(pci=pci, hipaa=hipaa, violations=violations, edges=edges, systems=systems)


CLASS_STYLE = {
    "cde": "fill:#7f1d1d,stroke:#fca5a5,color:#fff",
    "connected-to": "fill:#9a3412,stroke:#fdba74,color:#fff",
    "security-impacting": "fill:#854d0e,stroke:#fde047,color:#fff",
    "out-of-scope": "fill:#14532d,stroke:#86efac,color:#fff",
}


def to_mermaid(res: ScopeResult) -> str:
    """Generate a scope diagram straight from the computed result."""
    lines = ["flowchart LR"]
    zones: dict[str, list[str]] = {}
    for sid, s in res.systems.items():
        zones.setdefault(s.zone, []).append(sid)
    for zone, ids in sorted(zones.items()):
        lines.append(f'  subgraph z_{zone}["zone: {zone}"]')
        for sid in ids:
            tag = " 🩺PHI" if res.hipaa[sid] else ""
            lines.append(f'    {sid}["{sid}<br/><small>{res.pci[sid]}{tag}</small>"]:::{res.pci[sid].replace("-", "_")}')
        lines.append("  end")
    for a, b, meta in res.edges:
        label = ",".join(meta.get("carries", [])) or meta.get("port", "")
        arrow = "==>" if meta.get("carries") else "-->"
        if meta.get("carries") and not meta.get("encrypted"):
            label += " ⚠plaintext"
        lines.append(f"  {a} {arrow}|{label}| {b}" if label else f"  {a} {arrow} {b}")
    for cls, style in CLASS_STYLE.items():
        lines.append(f"  classDef {cls.replace('-', '_')} {style}")
    return "\n".join(lines)


def to_markdown(res: ScopeResult) -> str:
    out = ["# PCI / HIPAA Scope Report", "", "| System | Zone | Account | PCI category | ePHI |", "|---|---|---|---|---|"]
    order = ["cde", "connected-to", "security-impacting", "out-of-scope"]
    for sid in sorted(res.pci, key=lambda s: (order.index(res.pci[s]), s)):
        s = res.systems[sid]
        out.append(f"| `{sid}` | {s.zone} | {s.account} | **{res.pci[sid]}** | {'yes' if res.hipaa[sid] else ''} |")
    out += ["", "## Segmentation / scope violations", ""]
    out += [f"- ❌ {v}" for v in res.violations] or ["- ✅ none"]
    out += ["", "## Scope diagram", "", "```mermaid", to_mermaid(res), "```", ""]
    return "\n".join(out)
