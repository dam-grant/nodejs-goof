#!/usr/bin/env python3
"""Build (and optionally push) standalone repos from fixtures listed in standalone.json.

Each standalone repo gets the fixture's files at its root, the fixture.json in
.fixture/, and a generated README. Commits use fixed author, committer and
dates, so building the same fixtures twice gives the same commit ids and a
push of unchanged repos is a no-op.

The generated repos are build output. Never edit them by hand: change the
fixture here and publish again. Pushing overwrites their branches.

Usage:
  scripts/publish_standalone.py build                       # build into ./build/standalone
  scripts/publish_standalone.py build --out /tmp/repos fixture-npm-single
  scripts/publish_standalone.py push --owner my-org         # dry run: shows what would happen
  scripts/publish_standalone.py push --owner my-org --yes   # create missing private repos, force-push, open PRs

Pushing needs the GitHub CLI (gh), signed in with rights to create repos in --owner.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from fixtures_lib import FIXTURE_FILE, ROOT, Fixture, load_fixtures, load_standalone

MARKER = ".fixture"
FIXED_DATE = "2020-01-01T00:00:00Z"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "fixture-generator", "GIT_AUTHOR_EMAIL": "fixture-generator@example.invalid",
    "GIT_COMMITTER_NAME": "fixture-generator", "GIT_COMMITTER_EMAIL": "fixture-generator@example.invalid",
    "GIT_AUTHOR_DATE": FIXED_DATE, "GIT_COMMITTER_DATE": FIXED_DATE,
}


def git(repo: Path, *args: str, capture: bool = False) -> str:
    env = {**os.environ, **GIT_ENV}
    res = subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                         cwd=repo, env=env, check=True, text=True,
                         stdout=subprocess.PIPE if capture else subprocess.DEVNULL)
    return res.stdout.strip() if capture else ""


def readme(repo: dict, fx: Fixture) -> str:
    exp = fx.expected
    lines = [
        f"# {repo['name']}",
        "",
        "> **Test fixture. Intentionally vulnerable. Do not install, run or depend on this code.**",
        "",
        f"Generated from `fixtures/{fx.id}` by `scripts/publish_standalone.py`. Do not edit by hand.",
        "",
        f"- **Why this repo exists:** {repo.get('why', '-')}",
        f"- **Ecosystem:** {fx.ecosystem} ({fx.data['package_manager']})",
        f"- **Scenarios:** {', '.join(fx.data['scenarios'])}",
        f"- **Description:** {fx.data['description']}",
        "",
        "## Expected findings",
        "",
    ]
    if exp["clean"]:
        lines.append("None. Any finding is a false positive.")
    else:
        lines += ["| Advisory | Package | Version |", "|---|---|---|"]
        lines += [f"| {v['id']} | {v['package']} | {v['version']} |" for v in exp["must_report"]]
    lines += ["", f"Full expected results: `{MARKER}/{FIXTURE_FILE}`.", ""]
    return "\n".join(lines)


def write_tree(dest: Path, repo: dict, fx: Fixture) -> None:
    """Replace everything in dest except .git with the fixture's files."""
    for child in dest.iterdir():
        if child.name != ".git":
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    shutil.copytree(fx.path, dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns(FIXTURE_FILE))
    (dest / MARKER).mkdir()
    shutil.copy2(fx.path / FIXTURE_FILE, dest / MARKER / FIXTURE_FILE)
    (dest / "README.md").write_text(readme(repo, fx))


def commit_all(dest: Path, message: str) -> None:
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "--allow-empty", "-m", message)


def build_one(repo: dict, fixtures: dict[str, Fixture], out: Path) -> Path:
    dest = out / repo["name"]
    if dest.exists():
        # Only ever delete a folder this script made.
        if not (dest / MARKER).is_dir():
            raise SystemExit(f"refusing to overwrite {dest}: it was not made by this script")
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    git(dest, "init", "-q")

    base = fixtures[repo["fixture"]]
    write_tree(dest, repo, base)
    commit_all(dest, f"Generate from fixtures/{base.id}")

    pr = repo.get("pr")
    if pr:
        head = fixtures[pr["fixture"]]
        git(dest, "checkout", "-q", "-b", pr["branch"])
        write_tree(dest, repo, head)
        commit_all(dest, pr["title"])
        git(dest, "checkout", "-q", "main")
    return dest


def gh(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", "api", *args], text=True, capture_output=True, check=check)


def push_one(repo: dict, path: Path, owner: str, apply: bool) -> None:
    full = f"{owner}/{repo['name']}"
    exists = gh(f"repos/{full}", check=False).returncode == 0
    branches = ["main"] + ([repo["pr"]["branch"]] if repo.get("pr") else [])
    say = (lambda m: print(f"  {m}")) if apply else (lambda m: print(f"  would {m}"))

    if not exists:
        say(f"create private repo {full}")
        if apply:
            kind = json.loads(gh(f"users/{owner}").stdout).get("type")
            endpoint = f"orgs/{owner}/repos" if kind == "Organization" else "user/repos"
            gh(endpoint, "-f", f"name={repo['name']}", "-F", "private=true",
               "-f", "description=Test fixture. Intentionally vulnerable. Generated; do not edit.")
    say(f"force-push {', '.join(branches)} to {full}")
    if apply:
        url = f"https://github.com/{full}.git"
        subprocess.run(["git", "push", "--force", url, *[f"{b}:{b}" for b in branches]], cwd=path, check=True)

    pr = repo.get("pr")
    if pr:
        open_prs = [] if not exists else json.loads(
            gh(f"repos/{full}/pulls?state=open&head={owner}:{pr['branch']}").stdout)
        if open_prs:
            print(f"  PR already open: {open_prs[0]['html_url']}")
        else:
            say(f"open PR {pr['branch']} -> main")
            if apply:
                gh(f"repos/{full}/pulls", "-f", f"title={pr['title']}", "-f", f"head={pr['branch']}",
                   "-f", "base=main", "-f", "body=Generated test PR. Adds a vulnerable dependency on purpose.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["build", "push"])
    ap.add_argument("repos", nargs="*", help="repo names from standalone.json (default: all)")
    ap.add_argument("--out", type=Path, default=ROOT / "build" / "standalone", help="build folder")
    ap.add_argument("--owner", help="GitHub user or org to push to (push only)")
    ap.add_argument("--yes", action="store_true", help="really push; without it, push is a dry run")
    args = ap.parse_args()

    if args.action == "push" and not args.owner:
        ap.error("push needs --owner")

    fixtures = {fx.id: fx for fx in load_fixtures()}
    repos = load_standalone()
    if args.repos:
        unknown = set(args.repos) - {r["name"] for r in repos}
        if unknown:
            ap.error(f"not in standalone.json: {', '.join(sorted(unknown))}")
        repos = [r for r in repos if r["name"] in args.repos]

    for repo in repos:
        path = build_one(repo, fixtures, args.out)
        sha = git(path, "rev-parse", "--short", "main", capture=True)
        print(f"built {repo['name']} ({repo['fixture']}) main={sha}")
        if args.action == "push":
            push_one(repo, path, args.owner, args.yes)
    if args.action == "push" and not args.yes:
        print("\nDry run. Add --yes to create repos and push.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
