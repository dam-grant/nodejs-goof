#!/usr/bin/env python3
"""Check that every fixture and standalone.json are well formed.

Usage:
  scripts/validate.py            # check everything, exit 1 on problems
  scripts/validate.py --matrix   # also print the coverage matrix
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict

from fixtures_lib import load_fixtures, load_standalone, validate_fixture

REPO_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def check_standalone(fixture_ids: set[str]) -> list[str]:
    errs, names = [], set()
    for r in load_standalone():
        name = r.get("name", "")
        if not REPO_NAME.match(name):
            errs.append(f"standalone: bad repo name '{name}'")
        if name in names:
            errs.append(f"standalone: duplicate repo name '{name}'")
        names.add(name)
        if r.get("fixture") not in fixture_ids:
            errs.append(f"standalone {name}: unknown fixture '{r.get('fixture')}'")
        pr = r.get("pr")
        if pr is not None:
            if pr.get("fixture") not in fixture_ids:
                errs.append(f"standalone {name}: unknown pr.fixture '{pr.get('fixture')}'")
            if not pr.get("branch"):
                errs.append(f"standalone {name}: pr.branch is required")
    return errs


def print_matrix(fixtures) -> None:
    grid = defaultdict(set)
    scenarios = set()
    for fx in fixtures:
        for s in fx.data["scenarios"]:
            grid[fx.data["package_manager"]].add(s)
            scenarios.add(s)
    cols = sorted(scenarios)
    width = max(len(m) for m in grid) + 2
    print("\nCoverage matrix (package manager x scenario)\n")
    cw = max(len(c) for c in cols) + 1
    print("".ljust(width) + "".join(c.ljust(cw) for c in cols))
    for mgr in sorted(grid):
        row = "".join(("x" if c in grid[mgr] else ".").ljust(cw) for c in cols)
        print(mgr.ljust(width) + row)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--matrix", action="store_true", help="print the coverage matrix")
    args = ap.parse_args()

    fixtures = load_fixtures()
    problems = []
    for fx in fixtures:
        problems += [f"{fx.id}: {e}" for e in validate_fixture(fx)]
    problems += check_standalone({fx.id for fx in fixtures})

    for p in problems:
        print(f"ERROR {p}")
    print(f"{len(fixtures)} fixtures, {len(load_standalone())} standalone repos, {len(problems)} problems")
    if args.matrix:
        print_matrix(fixtures)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
