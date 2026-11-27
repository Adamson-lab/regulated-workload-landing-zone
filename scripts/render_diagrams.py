"""Extract every ```mermaid block from README.md and docs/**/*.md and render it
to SVG in docs/diagrams/ (requires mermaid-cli: npm i -g @mermaid-js/mermaid-cli).

    python scripts/render_diagrams.py
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "diagrams"
BLOCK = re.compile(r"```mermaid\n(.*?)```", re.S)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:50]


def main() -> int:
    mmdc = shutil.which("mmdc")
    if not mmdc:
        print("mmdc not found: npm i -g @mermaid-js/mermaid-cli")
        return 1
    OUT.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    n, failed = 0, []
    for md in sources:
        text = md.read_text(encoding="utf-8")
        for i, m in enumerate(BLOCK.finditer(text), 1):
            heading = "".join(re.findall(r"^#+ (.+)$", text[: m.start()], re.M)[-1:]) or "diagram"
            name = f"{slug(md.stem)}-{i:02d}-{slug(heading)}.svg"
            with tempfile.NamedTemporaryFile("w", suffix=".mmd", delete=False, encoding="utf-8") as f:
                f.write(m.group(1))
            r = subprocess.run([mmdc, "-i", f.name, "-o", str(OUT / name), "-b", "transparent", "-q"],
                               capture_output=True, text=True)
            Path(f.name).unlink()
            if r.returncode:
                failed.append((name, r.stderr.strip().splitlines()[-1:] if r.stderr else ""))
            else:
                n += 1
                print("  ✓", name)
    print(f"{n} diagrams rendered to {OUT.relative_to(ROOT)}")
    for name, err in failed:
        print("  ✗", name, err)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
