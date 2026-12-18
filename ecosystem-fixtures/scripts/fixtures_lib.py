"""Shared helpers for loading and checking fixtures.

A fixture is any directory under fixtures/ that holds a fixture.json file.
Its id is its path relative to fixtures/, for example "npm/npm-clean".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "fixtures"
STANDALONE_FILE = ROOT / "standalone.json"
FIXTURE_FILE = "fixture.json"

# Ecosystem names follow OSV (https://ossf.github.io/osv-schema/#affectedpackage-field).
ECOSYSTEMS = {
    "npm", "PyPI", "Go", "Maven", "NuGet", "crates.io", "RubyGems", "Packagist",
    "Pub", "Hex", "SwiftURL", "CocoaPods", "ConanCenter",
}
SCOPES = {"prod", "dev", "optional", "test"}


@dataclass
class Fixture:
    id: str
    path: Path
    data: dict

    @property
    def ecosystem(self) -> str:
        return self.data["ecosystem"]

    @property
    def expected(self) -> dict:
        return self.data["expected"]


def load_fixtures(only: list[str] | None = None) -> list[Fixture]:
    """Load every fixture, sorted by id. `only` filters by id or id prefix."""
    out = []
    for f in sorted(FIXTURES_DIR.rglob(FIXTURE_FILE)):
        fid = f.parent.relative_to(FIXTURES_DIR).as_posix()
        if only and not any(fid == o or fid.startswith(o.rstrip("/") + "/") for o in only):
            continue
        out.append(Fixture(fid, f.parent, json.loads(f.read_text())))
    return out


def load_standalone() -> list[dict]:
    return json.loads(STANDALONE_FILE.read_text())["repos"]


def normalize_name(ecosystem: str, name: str) -> str:
    """Normalize a package name so scanner output can be matched to fixtures."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    if ecosystem in {"NuGet", "Packagist", "RubyGems"}:
        return name.lower()
    return name


def normalize_version(version: str) -> str:
    return version[1:] if version.startswith("v") else version


def validate_fixture(fx: Fixture) -> list[str]:
    """Return a list of problems with one fixture. Empty means valid."""
    errs = []
    d = fx.data

    def need(key, typ):
        if not isinstance(d.get(key), typ):
            errs.append(f"'{key}' must be a {typ.__name__}")

    need("id", str)
    need("ecosystem", str)
    need("package_manager", str)
    need("scenarios", list)
    need("description", str)
    need("manifests", list)
    need("expected", dict)
    need("verified", dict)
    if errs:
        return errs

    if d["id"] != fx.id:
        errs.append(f"id '{d['id']}' does not match its folder '{fx.id}'")
    if d["ecosystem"] not in ECOSYSTEMS:
        errs.append(f"unknown ecosystem '{d['ecosystem']}'")
    for m in d["manifests"]:
        if not (fx.path / m).is_file():
            errs.append(f"listed manifest missing: {m}")

    gen = d.get("generate")
    if gen is not None:
        for k in ("tool", "image", "command"):
            if not isinstance(gen.get(k), str):
                errs.append(f"generate.{k} must be a string")

    exp = d["expected"]
    for k in ("packages", "must_report", "must_not_report"):
        if not isinstance(exp.get(k), list):
            errs.append(f"expected.{k} must be a list")
    if errs:
        return errs
    if not isinstance(exp.get("clean"), bool):
        errs.append("expected.clean must be true or false")
    if exp.get("clean") and exp["must_report"]:
        errs.append("a clean fixture cannot have must_report entries")
    if not exp.get("clean") and not exp["must_report"]:
        errs.append("a non-clean fixture needs at least one must_report entry")

    for p in exp["packages"]:
        if not p.get("name") or not p.get("version"):
            errs.append(f"package entry needs name and version: {p}")
        if p.get("scope", "prod") not in SCOPES:
            errs.append(f"bad scope '{p.get('scope')}' for {p.get('name')}")
    for v in exp["must_report"] + exp["must_not_report"]:
        for k in ("id", "package", "version"):
            if not v.get(k):
                errs.append(f"vuln entry needs '{k}': {v}")
        if not isinstance(v.get("aliases", []), list):
            errs.append(f"vuln aliases must be a list: {v.get('id')}")
    return errs
