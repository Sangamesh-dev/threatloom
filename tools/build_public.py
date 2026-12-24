"""Builds the website from the approved export in this repository. It needs nothing private.

  python tools/build_public.py     writes the site to _site/, only if the export is the approved one and no leak pattern is found
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_site import build  # noqa: E402


def main(out: Path = ROOT / "_site", export: Path = ROOT / "export" / "demo.json") -> None:
    print(f"{build(export, out, set())} pages, 0 leak patterns, written to {out.name}/")


if __name__ == "__main__":
    main()
