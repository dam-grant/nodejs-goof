#!/usr/bin/env python3
"""Convert OSV-Scanner JSON output into per-fixture normalized results.

Run OSV-Scanner over the whole fixtures/ tree, then split its output by fixture:

  osv-scanner scan source -r --all-packages --format json fixtures > /tmp/osv.json
  scripts/adapters/osv_scanner.py /tmp/osv.json --out results/osv-scanner
  scripts/score.py results/osv-scanner

Writing an adapter for another scanner: produce one file per fixture at
<out>/<fixture-id>.json in the normalized format described in README.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fixtures_lib import FIXTURES_DIR, load_fixtures  # noqa: E402


def fixture_for(path: Path, fixture_dirs: dict[Path, str]) -> str | None:
    """Return the id of the deepest fixture folder that contains `path`."""
    for parent in [path, *path.parents]:
        if parent in fixture_dirs:
            return fixture_dirs[parent]
    return None


def convert(raw: dict) -> dict[str, dict]:
    fixture_dirs = {fx.path.resolve(): fx.id for fx in load_fixtures()}
    out: dict[str, dict] = {}
    for result in raw.get("results", []):
        src = Path(result["source"]["path"]).resolve()
        fid = fixture_for(src, fixture_dirs)
        if fid is None:
            continue
        norm = out.setdefault(fid, {"scanner": "osv-scanner", "packages": [], "vulns": []})
        for p in result.get("packages", []):
            pkg = p["package"]
            entry = {"name": pkg["name"], "version": pkg["version"], "source": src.relative_to(FIXTURES_DIR).as_posix()}
            groups = p.get("dependency_groups")
            if groups is not None:
                entry["scope"] = "dev" if "dev" in groups else "prod"
            norm["packages"].append(entry)
            for v in p.get("vulnerabilities", []):
                vuln = {"id": v["id"], "aliases": v.get("aliases", []),
                        "package": pkg["name"], "version": pkg["version"]}
                if "scope" in entry:
                    vuln["scope"] = entry["scope"]
                norm["vulns"].append(vuln)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("raw", type=Path, help="OSV-Scanner JSON output")
    ap.add_argument("--out", type=Path, required=True, help="folder for normalized results")
    args = ap.parse_args()

    results = convert(json.loads(args.raw.read_text()))
    for fid, norm in results.items():
        dest = args.out / f"{fid}.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(norm, indent=2) + "\n")
    print(f"wrote {len(results)} fixture results to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
