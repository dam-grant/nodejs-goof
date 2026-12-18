#!/usr/bin/env python3
"""Check fixtures' expected advisories against the live OSV database.

Advisory data changes over time. Run this nightly so that a failing scanner
score can be told apart from a change in the advisory data.

It checks that:
  - every must_report advisory is still returned by OSV for that package version
  - no must_not_report advisory is returned
  - clean fixtures' packages still have no advisories

Usage:
  scripts/osv_check.py            # all fixtures
  scripts/osv_check.py npm/       # some fixtures
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request

from fixtures_lib import load_fixtures

OSV_QUERY = "https://api.osv.dev/v1/query"


def osv_ids(ecosystem: str, name: str, version: str) -> set[str]:
    body = json.dumps({"package": {"name": name, "ecosystem": ecosystem}, "version": version}).encode()
    req = urllib.request.Request(OSV_QUERY, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        vulns = json.load(resp).get("vulns", [])
    return {i for v in vulns for i in (v["id"], *v.get("aliases", []))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("fixtures", nargs="*", help="fixture ids or prefixes (default: all)")
    args = ap.parse_args()

    cache: dict[tuple, set[str]] = {}

    def ids_for(eco, name, ver):
        if (eco, name, ver) not in cache:
            cache[(eco, name, ver)] = osv_ids(eco, name, ver)
        return cache[(eco, name, ver)]

    problems = 0
    for fx in load_fixtures(args.fixtures or None):
        eco, exp = fx.ecosystem, fx.expected
        issues = []
        for v in exp["must_report"]:
            if not ({v["id"], *v.get("aliases", [])} & ids_for(eco, v["package"], v["version"])):
                issues.append(f"OSV no longer reports {v['id']} for {v['package']}@{v['version']}")
        for v in exp["must_not_report"]:
            if {v["id"], *v.get("aliases", [])} & ids_for(eco, v["package"], v["version"]):
                issues.append(f"OSV now reports {v['id']} for {v['package']}@{v['version']}")
        if exp["clean"]:
            for p in exp["packages"]:
                found = ids_for(eco, p["name"], p["version"])
                if found:
                    issues.append(f"clean package {p['name']}@{p['version']} now has advisories: {sorted(found)[:3]}")
        print(f"{'ok   ' if not issues else 'DRIFT'} {fx.id}")
        for i in issues:
            print(f"      - {i}")
        problems += len(issues)
    print(f"{problems} drift problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
