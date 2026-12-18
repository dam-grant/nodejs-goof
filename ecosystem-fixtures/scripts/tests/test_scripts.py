"""Unit tests for the fixture tooling. Run: python3 -m unittest discover -s scripts/tests"""

from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "adapters"))

import fixtures_lib  # noqa: E402
import osv_scanner  # noqa: E402
import publish_standalone  # noqa: E402
import score  # noqa: E402


def fixture(fid: str) -> fixtures_lib.Fixture:
    return next(fx for fx in fixtures_lib.load_fixtures() if fx.id == fid)


def perfect_result(fx: fixtures_lib.Fixture) -> dict:
    """A scanner result that reports exactly what the fixture expects."""
    exp = fx.expected
    return {"packages": copy.deepcopy(exp["packages"]), "vulns": copy.deepcopy(exp["must_report"])}


class FixturesTest(unittest.TestCase):
    def test_all_fixtures_valid(self):
        for fx in fixtures_lib.load_fixtures():
            with self.subTest(fx.id):
                self.assertEqual(fixtures_lib.validate_fixture(fx), [])

    def test_prefix_filter(self):
        ids = [fx.id for fx in fixtures_lib.load_fixtures(["npm"])]
        self.assertTrue(ids and all(i.startswith("npm/") for i in ids))

    def test_pypi_name_normalization(self):
        self.assertEqual(fixtures_lib.normalize_name("PyPI", "PyYAML"), "pyyaml")
        self.assertEqual(fixtures_lib.normalize_name("PyPI", "zope.interface"), "zope-interface")
        self.assertEqual(fixtures_lib.normalize_name("npm", "Foo"), "Foo")


class ScoreTest(unittest.TestCase):
    def test_perfect_result_passes_every_fixture(self):
        for fx in fixtures_lib.load_fixtures():
            with self.subTest(fx.id):
                self.assertTrue(score.score_fixture(fx, perfect_result(fx))["passed"])

    def test_missing_results_fail(self):
        r = score.score_fixture(fixture("npm/npm-clean"), None)
        self.assertFalse(r["passed"])

    def test_missed_vuln_fails(self):
        fx = fixture("npm/npm-lockfile-v3-direct")
        res = perfect_result(fx)
        res["vulns"] = []
        r = score.score_fixture(fx, res)
        self.assertFalse(r["passed"])
        self.assertEqual(r["vulns_found"], 0)

    def test_match_by_alias(self):
        fx = fixture("npm/npm-lockfile-v3-direct")
        res = perfect_result(fx)
        res["vulns"] = [{"id": "SCANNER-123", "aliases": ["CVE-2019-10744"], "package": "lodash", "version": "4.17.4"}]
        self.assertTrue(score.score_fixture(fx, res)["passed"])

    def test_clean_fixture_with_finding_fails(self):
        fx = fixture("npm/npm-clean")
        res = perfect_result(fx)
        res["vulns"] = [{"id": "GHSA-xxxx", "package": "ms", "version": "2.1.3"}]
        r = score.score_fixture(fx, res)
        self.assertFalse(r["passed"])
        self.assertEqual(r["false_positives"], 1)

    def test_wrong_scope_fails(self):
        fx = fixture("npm/npm-dev-only")
        res = perfect_result(fx)
        for v in res["vulns"]:
            v["scope"] = "prod"
        self.assertFalse(score.score_fixture(fx, res)["passed"])

    def test_scope_not_reported_is_not_penalised(self):
        fx = fixture("npm/npm-dev-only")
        res = perfect_result(fx)
        for item in res["packages"] + res["vulns"]:
            item.pop("scope", None)
        self.assertTrue(score.score_fixture(fx, res)["passed"])

    def test_pypi_names_match_case_insensitively(self):
        fx = fixture("python/requirements-pinned")
        res = perfect_result(fx)
        for item in res["packages"] + res["vulns"]:
            key = "name" if "name" in item else "package"
            item[key] = "PyYAML"
        self.assertTrue(score.score_fixture(fx, res)["passed"])


class OsvAdapterTest(unittest.TestCase):
    def test_convert_splits_by_fixture_and_maps_scope(self):
        fx = fixture("npm/npm-dev-only")
        raw = {"results": [{
            "source": {"path": str(fx.path / "package-lock.json"), "type": "lockfile"},
            "packages": [
                {"package": {"name": "ms", "version": "2.1.3", "ecosystem": "npm"}},
                {"package": {"name": "lodash", "version": "4.17.4", "ecosystem": "npm"},
                 "dependency_groups": ["dev"],
                 "vulnerabilities": [{"id": "GHSA-jf85-cpcp-j695", "aliases": ["CVE-2019-10744"]}]},
            ],
        }, {
            "source": {"path": "/somewhere/else/package-lock.json", "type": "lockfile"},
            "packages": [{"package": {"name": "x", "version": "1", "ecosystem": "npm"}}],
        }]}
        out = osv_scanner.convert(raw)
        self.assertEqual(list(out), ["npm/npm-dev-only"])
        self.assertEqual(out["npm/npm-dev-only"]["vulns"][0]["scope"], "dev")
        self.assertTrue(score.score_fixture(fx, out["npm/npm-dev-only"])["passed"])


class PublishTest(unittest.TestCase):
    def test_build_is_deterministic_and_has_pr_branch(self):
        repo = next(r for r in fixtures_lib.load_standalone() if r.get("pr"))
        fixtures = {fx.id: fx for fx in fixtures_lib.load_fixtures()}
        shas = []
        with tempfile.TemporaryDirectory() as tmp:
            for _ in range(2):
                path = publish_standalone.build_one(repo, fixtures, Path(tmp))
                shas.append(publish_standalone.git(path, "rev-parse", "main", repo["pr"]["branch"], capture=True))
            self.assertEqual(shas[0], shas[1])
            self.assertTrue((path / ".fixture" / "fixture.json").is_file())
            self.assertFalse((path / "fixture.json").exists())
            files = subprocess.run(["git", "ls-tree", "--name-only", "main"], cwd=path,
                                   capture_output=True, text=True, check=True).stdout.split()
            self.assertIn("README.md", files)

    def test_refuses_to_overwrite_unknown_folder(self):
        repo = fixtures_lib.load_standalone()[0]
        fixtures = {fx.id: fx for fx in fixtures_lib.load_fixtures()}
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / repo["name"]).mkdir()
            (Path(tmp) / repo["name"] / "precious.txt").write_text("keep me")
            with self.assertRaises(SystemExit):
                publish_standalone.build_one(repo, fixtures, Path(tmp))
            self.assertTrue((Path(tmp) / repo["name"] / "precious.txt").exists())


if __name__ == "__main__":
    unittest.main()
