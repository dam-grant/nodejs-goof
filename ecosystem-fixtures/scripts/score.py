#!/usr/bin/env python3
"""Score a scanner's normalized results against each fixture's expected results.

Usage:
  scripts/score.py results/osv-scanner            # table, exit 1 if any fixture fails
  scripts/score.py results/osv-scanner --json     # machine-readable report
  scripts/score.py results/osv-scanner npm python # only some fixtures

<results> holds one file per fixture: <results>/<fixture-id>.json.
A fixture with no results file counts as "not scanned" and fails.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from fixtures_lib import Fixture, load_fixtures, normalize_name, normalize_version


def _key(eco: str, name: str, version: str) -> tuple[str, str]:
    return normalize_name(eco, name), normalize_version(str(version))


def _ids(v: dict) -> set[str]:
    return {v["id"], *v.get("aliases", [])}


def _scope_ok(expected: dict, reported: dict) -> bool:
    # Only checked when both sides state a scope.
    return "scope" not in expected or "scope" not in reported or expected["scope"] == reported["scope"]


def score_fixture(fx: Fixture, result: dict | None) -> dict:
    eco, exp = fx.ecosystem, fx.expected
    report = {"fixture": fx.id, "ecosystem": eco, "package_manager": fx.data["package_manager"],
              "problems": [], "packages_expected": len(exp["packages"]), "packages_found": 0,
              "vulns_expected": len(exp["must_report"]), "vulns_found": 0, "false_positives": 0}
    if result is None:
        report["problems"].append("not scanned: no results file")
        report["passed"] = False
        return report

    pkgs = result.get("packages", [])
    vulns = result.get("vulns", [])

    for p in exp["packages"]:
        k = _key(eco, p["name"], p["version"])
        hits = [r for r in pkgs if _key(eco, r["name"], r["version"]) == k]
        if not hits:
            report["problems"].append(f"package not found: {p['name']}@{p['version']}")
        elif not any(_scope_ok(p, r) for r in hits):
            report["problems"].append(f"wrong scope for {p['name']}: expected {p['scope']}, got {hits[0]['scope']}")
        else:
            report["packages_found"] += 1

    def matches(e: dict, r: dict) -> bool:
        return bool(_ids(e) & _ids(r)) and normalize_name(eco, e["package"]) == normalize_name(eco, r["package"])

    for e in exp["must_report"]:
        hits = [r for r in vulns if matches(e, r)]
        if not hits:
            report["problems"].append(f"missed {e['id']} in {e['package']}@{e['version']}")
        elif not any(_scope_ok(e, r) for r in hits):
            report["problems"].append(f"wrong scope for {e['id']}: expected {e['scope']}")
        else:
            report["vulns_found"] += 1

    for e in exp["must_not_report"]:
        if any(matches(e, r) for r in vulns):
            report["problems"].append(f"false positive: {e['id']} in {e['package']}")
            report["false_positives"] += 1

    if exp["clean"] and vulns:
        report["false_positives"] += len(vulns)
        ids = sorted({v["id"] for v in vulns})
        report["problems"].append(f"clean fixture reported {len(vulns)} vulns: {', '.join(ids[:5])}")

    report["passed"] = not report["problems"]
    return report


def summarize(reports: list[dict]) -> dict[str, dict]:
    by_eco: dict[str, dict] = defaultdict(lambda: defaultdict(int))
    for r in reports:
        s = by_eco[r["ecosystem"]]
        s["fixtures"] += 1
        s["passed"] += r["passed"]
        for k in ("packages_expected", "packages_found", "vulns_expected", "vulns_found", "false_positives"):
            s[k] += r[k]
    return {k: dict(v) for k, v in sorted(by_eco.items())}


def pct(a: int, b: int) -> str:
    return "n/a" if b == 0 else f"{100 * a / b:.0f}%"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", type=Path, help="folder of normalized results")
    ap.add_argument("fixtures", nargs="*", help="fixture ids or prefixes (default: all)")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args()

    reports = []
    for fx in load_fixtures(args.fixtures or None):
        f = args.results / f"{fx.id}.json"
        reports.append(score_fixture(fx, json.loads(f.read_text()) if f.is_file() else None))
    summary = summarize(reports)

    if args.json:
        print(json.dumps({"fixtures": reports, "by_ecosystem": summary}, indent=2))
    else:
        for r in reports:
            print(f"{'PASS' if r['passed'] else 'FAIL'}  {r['fixture']}")
            for p in r["problems"]:
                print(f"      - {p}")
        print(f"\n{'ecosystem':<12}{'fixtures':>10}{'pkg recall':>12}{'vuln recall':>13}{'false pos':>11}")
        for eco, s in summary.items():
            print(f"{eco:<12}{s['passed']:>5}/{s['fixtures']:<4}"
                  f"{pct(s['packages_found'], s['packages_expected']):>12}"
                  f"{pct(s['vulns_found'], s['vulns_expected']):>13}{s['false_positives']:>11}")
    return 0 if all(r["passed"] for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
