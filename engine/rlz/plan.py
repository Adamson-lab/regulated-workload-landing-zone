"""Read a `terraform show -json` plan and flatten resources across modules."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Resource:
    address: str
    type: str
    name: str
    values: dict

    @property
    def tags(self) -> dict:
        v = self.values
        return {**(v.get("tags_all") or {}), **(v.get("tags") or {})}

    @property
    def scope(self) -> str:
        return self.tags.get("compliance-scope", "")


def _walk(module: dict):
    for r in module.get("resources", []) or []:
        if r.get("mode", "managed") == "managed":
            yield Resource(r["address"], r["type"], r.get("name", ""), r.get("values") or {})
    for child in module.get("child_modules", []) or []:
        yield from _walk(child)


def load_plan(path: str | Path) -> list[Resource]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    root = (data.get("planned_values") or {}).get("root_module") or {}
    return list(_walk(root))


def by_type(resources: list[Resource], *types: str) -> list[Resource]:
    return [r for r in resources if r.type in types]
