#!/usr/bin/env python3
"""Regenerate fixture lockfiles with the real package manager.

Each fixture's fixture.json has a "generate" block:
  {"tool": "npm", "image": "node:22", "setup": "...optional...", "command": "npm install --package-lock-only ..."}

The command runs in the fixture folder. It must only resolve and write a
lockfile: never install-and-run project code (use --ignore-scripts and similar).

Usage:
  scripts/regen.py                      # all fixtures, inside Docker
  scripts/regen.py npm/npm-clean python # some fixtures (id or id prefix)
  scripts/regen.py --local              # use tools installed on this machine
  scripts/regen.py --check              # regenerate in a temp copy and report drift; changes nothing
"""

from __future__ import annotations

import argparse
import filecmp
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from fixtures_lib import FIXTURE_FILE, Fixture, load_fixtures


def run_generate(fx: Fixture, workdir: Path, local: bool) -> None:
    gen = fx.data["generate"]
    if local:
        # On the host, "setup" is skipped: the tool is assumed to be installed.
        cmd = ["sh", "-c", gen["command"]]
    else:
        steps = [s for s in (gen.get("setup"), gen["command"]) if s]
        steps.append(f"chown -R {os.getuid()}:{os.getgid()} /work")
        cmd = ["docker", "run", "--rm", "-v", f"{workdir}:/work", "-w", "/work",
               gen["image"], "sh", "-c", " && ".join(steps)]
    subprocess.run(cmd, cwd=workdir, check=True)


def lockfiles(fx: Fixture) -> list[str]:
    """Files the generator writes from scratch. Everything else is copied in as input."""
    hand_written = {"package.json", "pyproject.toml", "Cargo.toml", "Gemfile", "composer.json", "go.mod"}
    return [m for m in fx.data["manifests"] if Path(m).name not in hand_written]


def check(fx: Fixture, local: bool) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "fx"
        ignore = shutil.ignore_patterns(*lockfiles(fx), FIXTURE_FILE)
        shutil.copytree(fx.path, work, ignore=ignore)
        run_generate(fx, work, local)
        drift = [m for m in fx.data["manifests"]
                 if not (work / m).exists() or not filecmp.cmp(fx.path / m, work / m, shallow=False)]
    if drift:
        print(f"DRIFT {fx.id}: {', '.join(drift)}")
    else:
        print(f"ok    {fx.id}")
    return not drift


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("fixtures", nargs="*", help="fixture ids or prefixes (default: all)")
    ap.add_argument("--local", action="store_true", help="run on the host instead of Docker")
    ap.add_argument("--check", action="store_true", help="report drift without changing files")
    args = ap.parse_args()

    fixtures = [fx for fx in load_fixtures(args.fixtures or None) if fx.data.get("generate")]
    if not fixtures:
        print("no fixtures with a generate block matched")
        return 1

    failed = 0
    for fx in fixtures:
        try:
            if args.check:
                failed += not check(fx, args.local)
            else:
                print(f"--- {fx.id} ({fx.data['generate']['tool']})")
                run_generate(fx, fx.path, args.local)
        except subprocess.CalledProcessError as e:
            print(f"FAILED {fx.id}: exit {e.returncode}")
            failed += 1
    print(f"{len(fixtures) - failed}/{len(fixtures)} ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
