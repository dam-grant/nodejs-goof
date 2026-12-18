# Package manager ecosystem fixtures

> **Test fixtures. Intentionally vulnerable. Never install, build or run these projects.**

Small projects with known dependencies and known vulnerabilities, one per
package manager and scenario. Each one says exactly what a dependency scanner
should find, so we can measure scanner coverage per ecosystem.

## How it fits together

- **`fixtures/`** is the source of truth. One folder per test case.
- **`standalone.json`** lists the few fixtures that are also published as their
  own repo, for tests that need a real single-project repo (onboarding, PR scanning).
- **`scripts/`** validates, regenerates, scores and publishes.

```
fixtures/<ecosystem>/<case>/
  fixture.json        metadata, how to regenerate, expected results
  package.json ...    the project's manifests and lockfiles
scripts/
  validate.py         check fixtures and standalone.json; --matrix prints coverage
  regen.py            regenerate lockfiles with the real tool (Docker or --local); --check reports drift
  osv_check.py        check expected advisories against live OSV data
  score.py            score a scanner's results against expected results
  adapters/           convert a scanner's output to the normalized format
  publish_standalone.py  build standalone repos, and push them with --yes
```

## Current fixtures

| Ecosystem | Package manager | Cases |
|---|---|---|
| npm | npm | lockfile v3 direct, transitive, dev-only, clean, workspaces |
| npm | yarn classic, pnpm | direct |
| PyPI | pip, Poetry, uv | requirements.txt pinned, Poetry direct, uv direct |
| Go | go modules | direct |
| Maven | Maven | pom.xml direct, with a transitive dependency to resolve |
| NuGet | PackageReference | direct, no lockfile |
| crates.io | Cargo | direct |
| RubyGems | Bundler | direct |
| Packagist | Composer | direct |

Run `scripts/validate.py --matrix` for the full package manager by scenario grid.

## fixture.json

```json
{
  "id": "npm/npm-dev-only",
  "ecosystem": "npm",
  "package_manager": "npm",
  "scenarios": ["dev-scope", "lockfile"],
  "description": "Vulnerable package is a devDependency only.",
  "manifests": ["package.json", "package-lock.json"],
  "generate": {
    "tool": "npm",
    "image": "node:22",
    "setup": "optional; runs in Docker only",
    "command": "npm install --package-lock-only --ignore-scripts"
  },
  "expected": {
    "packages": [{"name": "lodash", "version": "4.17.4", "direct": true, "scope": "dev"}],
    "must_report": [{"id": "GHSA-jf85-cpcp-j695", "aliases": ["CVE-2019-10744"],
                     "package": "lodash", "version": "4.17.4", "scope": "dev"}],
    "must_not_report": [],
    "clean": false
  },
  "verified": {"source": "osv.dev", "date": "2026-12-18"}
}
```

- **`ecosystem`** uses OSV ecosystem names (`npm`, `PyPI`, `Go`, `Maven`, ...).
- **`generate`** is `null` for manifest-only fixtures (no lockfile).
- **`must_report`** lists the advisories a scanner must find. It doesn't need
  to list every advisory for a package: extra findings are fine, unless the
  fixture is `clean` or the advisory is in `must_not_report`.
- **`scope`** and **`path`** are optional. Scope is only checked when the
  scanner reports one.

## Scoring a scanner

1. Run the scanner over `fixtures/`.
2. Convert its output with an adapter into one file per fixture:
   `results/<scanner>/<fixture-id>.json`.
3. Run `scripts/score.py results/<scanner>`.

Normalized result format:

```json
{
  "packages": [{"name": "lodash", "version": "4.17.4", "scope": "dev"}],
  "vulns": [{"id": "GHSA-jf85-cpcp-j695", "aliases": ["CVE-2019-10744"],
             "package": "lodash", "version": "4.17.4", "scope": "dev"}]
}
```

A vulnerability matches when any of its id or aliases match the expected id or
aliases, for the same package. PyPI names are compared PEP 503-normalized;
NuGet, Packagist and RubyGems names case-insensitively.

Example with the OSV-Scanner baseline (it passes all fixtures today):

```bash
osv-scanner scan source -r --all-packages --format json fixtures > /tmp/osv.json
```

```bash
scripts/adapters/osv_scanner.py /tmp/osv.json --out results/osv-scanner
```

```bash
scripts/score.py results/osv-scanner
```

To add another scanner, write an adapter in `scripts/adapters/` that produces
the normalized format.

## Adding a fixture

1. Create `fixtures/<ecosystem>/<case>/` with the hand-written manifest.
2. Add `fixture.json`. Pick advisories that are well known and stable.
3. Generate the lockfile with the real tool. Never hand-write lockfiles,
   except for cases that are malformed on purpose.

   ```bash
   scripts/regen.py <ecosystem>/<case>
   ```

   This runs the tool in Docker. Add `--local` to use tools installed on your machine.

4. Check the advisories still match OSV, then validate.

   ```bash
   scripts/osv_check.py <ecosystem>/<case>
   ```

   ```bash
   scripts/validate.py --matrix
   ```

5. Score the OSV-Scanner baseline against it. If the baseline disagrees,
   decide whether the fixture or the baseline is wrong, and note it.

## Keeping fixtures current

- **Advisory drift:** `scripts/osv_check.py` fails when OSV stops reporting an
  expected advisory, or a clean fixture gets one. CI runs it nightly.
- **Lockfile drift:** `scripts/regen.py --check` regenerates into a temp folder
  and reports differences. Manifests with ranges (for example Poetry's
  transitive dependencies) drift over time; that's expected.

## Standalone repos

Most cases only need to live here. A few need to be a real repo of their own,
listed in `standalone.json`. They are build output: never edit them by hand.

```bash
scripts/publish_standalone.py build
```

This writes `build/standalone/<repo>/`, a git repo with the fixture at its
root, the fixture.json in `.fixture/`, and a generated README. Commits use fixed
authors and dates, so unchanged fixtures produce the same commit ids. A repo
with a `pr` block also gets a branch that changes it to another fixture, for
PR-scanning tests.

To publish (needs the GitHub CLI, signed in with rights to create repos):

```bash
scripts/publish_standalone.py push --owner <org>
```

That is a dry run. Add `--yes` to create missing repos as **private**,
force-push their branches, and open the PR for `pr` repos.

## Safety

- Keep this repo and every standalone repo private.
- Lockfile commands must only resolve (`--package-lock-only`,
  `--ignore-scripts`, `--no-install`). Never install and run fixture code.
- Only use packages with known vulnerabilities, never real malware.
- Expect Dependabot and other scanners to flag these repos. Either turn
  Dependabot alerts off, or keep them on as another baseline to compare against.
