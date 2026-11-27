"""Load and validate the unified control catalog."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

FRAMEWORKS = ("pci", "hipaa", "soc2")
LAYERS = {"preventive", "detective", "responsive"}


@dataclass
class Control:
    id: str
    title: str
    layer: str
    pci: list[str] = field(default_factory=list)
    hipaa: list[str] = field(default_factory=list)
    soc2: list[str] = field(default_factory=list)
    implemented_by: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    params: dict = field(default_factory=dict)

    def clauses(self, fw: str) -> list[str]:
        return getattr(self, fw)


@dataclass
class Catalog:
    controls: list[Control]
    frameworks: dict

    def by_id(self) -> dict[str, Control]:
        return {c.id: c for c in self.controls}

    def control_for_check(self, check_id: str) -> Control | None:
        for c in self.controls:
            if check_id in c.checks:
                return c
        return None

    def clause_index(self, fw: str) -> dict[str, list[str]]:
        """clause -> [control ids] (reverse crosswalk)."""
        idx: dict[str, list[str]] = {}
        for c in self.controls:
            for cl in c.clauses(fw):
                idx.setdefault(cl, []).append(c.id)
        return dict(sorted(idx.items(), key=lambda kv: _clause_key(kv[0])))


def _clause_key(clause: str):
    parts = []
    for p in clause.replace("(", ".").replace(")", "").split("."):
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return parts


class CatalogError(ValueError):
    pass


def load_catalog(path: str | Path) -> Catalog:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    controls = [Control(**c) for c in data["controls"]]
    errors = validate(controls)
    if errors:
        raise CatalogError("; ".join(errors))
    return Catalog(controls=controls, frameworks=data.get("frameworks", {}))


def validate(controls: list[Control]) -> list[str]:
    errors, seen_ids, seen_checks = [], set(), {}
    for c in controls:
        if c.id in seen_ids:
            errors.append(f"duplicate control id {c.id}")
        seen_ids.add(c.id)
        if c.layer not in LAYERS:
            errors.append(f"{c.id}: invalid layer {c.layer!r}")
        if not any(c.clauses(fw) for fw in FRAMEWORKS):
            errors.append(f"{c.id}: maps to no framework clause")
        if not c.implemented_by:
            errors.append(f"{c.id}: has no implementation")
        for chk in c.checks:
            if chk in seen_checks:
                errors.append(f"check {chk} bound to both {seen_checks[chk]} and {c.id}")
            seen_checks[chk] = c.id
    return errors
