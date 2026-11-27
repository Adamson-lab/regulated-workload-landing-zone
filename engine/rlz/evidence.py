"""Tamper-evident audit evidence packs.

Each artifact is hashed (SHA-256) and appended to a hash chain:
    link_n = sha256(link_{n-1} || artifact_sha256 || path)
The final link is the pack's seal. Change one byte of any artifact, reorder,
add or remove one, and `verify` fails. In production the seal is written to
the S3 Object Lock (COMPLIANCE mode) evidence bucket so it cannot be rewritten.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _link(prev: str, digest: str, rel: str) -> str:
    return hashlib.sha256(f"{prev}{digest}{rel}".encode()).hexdigest()


def build_pack(out_dir: str | Path, artifacts: dict[str, Path], control_map: dict[str, list[str]],
               meta: dict | None = None) -> dict:
    """artifacts: {relative name in pack -> source path}; control_map: {name -> [control ids]}."""
    out = Path(out_dir)
    (out / "artifacts").mkdir(parents=True, exist_ok=True)
    prev, entries = GENESIS, []
    for rel in sorted(artifacts):
        dst = out / "artifacts" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(artifacts[rel], dst)
        digest = sha256_file(dst)
        prev = _link(prev, digest, rel)
        entries.append({"path": rel, "sha256": digest, "chain": prev, "controls": control_map.get(rel, [])})
    manifest = {
        "schema": "rlz-evidence/v1",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": meta or {},
        "entries": entries,
        "seal": prev,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_pack(pack_dir: str | Path) -> list[str]:
    pack = Path(pack_dir)
    manifest = json.loads((pack / "manifest.json").read_text(encoding="utf-8"))
    problems, prev = [], GENESIS
    listed = set()
    for e in manifest["entries"]:
        p = pack / "artifacts" / e["path"]
        listed.add(e["path"])
        if not p.exists():
            problems.append(f"missing artifact {e['path']}")
            continue
        digest = sha256_file(p)
        if digest != e["sha256"]:
            problems.append(f"content altered: {e['path']}")
        prev = _link(prev, digest, e["path"])
        if prev != e["chain"]:
            problems.append(f"chain broken at {e['path']}")
    if prev != manifest["seal"]:
        problems.append("seal mismatch — pack was modified after sealing")
    for p in (pack / "artifacts").rglob("*"):
        if p.is_file() and p.relative_to(pack / "artifacts").as_posix() not in listed:
            problems.append(f"unlisted artifact injected: {p.relative_to(pack / 'artifacts').as_posix()}")
    return problems
