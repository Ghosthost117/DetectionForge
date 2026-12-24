# DetectionForge

**Detection as code for Microsoft Sentinel & Defender XDR. Easy as 1-2-3.**

[![DetectionForge CI](https://github.com/Ghosthost117/DetectionForge/actions/workflows/ci.yml/badge.svg)](https://github.com/Ghosthost117/DetectionForge/actions/workflows/ci.yml) [![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/) ![Release](https://img.shields.io/badge/release-v0.3.1--preview-orange)

Bring existing detection rules into version control, write native KQL, test changes, and review deployments. DetectionForge gives Microsoft SOC teams a lightweight engineering workflow without replacing KQL or inventing a proprietary rule language.

| 1 — Author or import | 2 — Validate | 3 — Review and deploy |
| --- | --- | --- |
| `forge new` or `forge import` | `forge check`, `forge test` | `forge plan`, `forge deploy` |

**Preview:** 16 disabled Microsoft starter detections, 112 synthetic positive/negative scenarios, and guided local setup. The cloud adapters and onboarding flow are tested with mocks, not a live tenant. Never deploy this preview directly into production.

## Quick start — no Azure subscription needed

Clone/fork this repository, use Python 3.11+, and run two commands from the repository root:

```bash
python -m pip install .
forge demo
```

The demo validates the starter library, compiles synthetic cases, imports and stages fictional Sentinel/XDR rules in a temporary project, and compiles native API payloads. No credentials, tenant access, or writes to your project. Results are **COMPILED**, not live KQL passes.

```bash
forge catalog
forge check
forge test --require-fixtures
```

If `forge` is not on your PATH, use `python -m detectionforge` in place of `forge`. Upgrading an existing checkout? See [upgrade instructions](UPGRADE.md).

Create a detection:

```bash
# 1. Scaffold an editable KQL, YAML and fixture example
forge new sentinel suspicious-sign-in

# Edit the generated files in detections/sentinel/suspicious-sign-in/

# 2. Validate
forge check
forge test --platform sentinel --rule suspicious-sign-in

# 3. Preview the native API payload; no connection or writes
forge plan --target sentinel-lab --rule suspicious-sign-in --json
```

Use `forge new xdr my-detection` for XDR. Already have KQL? Use `forge new sentinel my-rule --query existing.kql` and add matching fixtures. In an empty project, `forge init` creates two editable sample rules, their tests and placeholder targets.

## Import your existing detections

**Read-only import is always the first step.**

Try with the included fictional API responses:

```bash
forge import sentinel --from-file fixtures/import/sentinel.json
forge import xdr --from-file fixtures/import/xdr.json
```

For an isolated Microsoft lab, run the guided setup for your platform, then authenticate a read-only identity using the [Microsoft setup guide](docs/microsoft-setup.md):

```bash
forge setup sentinel
# Or: forge setup xdr
forge doctor
```

Setup stores validated identifiers in git-ignored `forge.local.yml`, never asks for secrets, and does not authenticate or verify cloud access. Then import the platform you configured:

```bash
forge import sentinel
forge import xdr
```

A single target (or the only fully configured target) for each platform is selected automatically; use `--target sentinel-lab` if multiple are configured.

DetectionForge reads all rule pages, writes each original API object to a private snapshot, and creates an inventory with three outcomes:
- **candidate** — can be converted into our supported YAML/KQL schema.
- **review** — unsupported settings, schema or rule type; full snapshot preserved.
- **already-managed** — existing DetectionForge ownership marker; snapshot preserved.

Every raw API object is retained, even when conversion is not possible. Imported rules never automatically appear in the deployable tree or change their active state.

Review the generated `inventory.md` and `inventory.json` in the printed import directory. Stage a reviewed candidate into version control:

```bash
forge onboard sentinel --from forge-out/imports/<import-directory> --all
forge check
forge plan --target sentinel-lab --online --adopt-only
```

`onboard` only copies local YAML/KQL. The source target and native ID remain bound to the rule. Compatible candidates can be explicitly adopted after reviewing an online plan; unsupported rules remain export-only. See [onboarding guide](docs/onboarding.md) for supported configurations and safeguards.

## Rules and tests

| Platform | Rule | Focus |
| --- | --- | --- |
| Sentinel | failed-sign-ins | Repeated credential-validation failures by IP |
| Sentinel | privileged-role-membership | Direct and PIM directory role assignments/activations |
| Sentinel | risky-successful-signin | High-risk successful sign-in |
| Sentinel | mfa-failure-burst | Repeated MFA-related failures |
| Sentinel | legacy-auth-success | Successful legacy-capable client sign-in |
| Sentinel | disabled-account-attempt | Attempt against disabled account |
| Sentinel | azure-role-assignment | Azure RBAC assignment write |
| Sentinel | nsg-rule-changed | Network security group rule change |
| XDR | mshta-remote-content | MSHTA remote content reference |
| XDR | office-spawns-shell | Office child interpreter including original image names |
| XDR | powershell-encoded | PowerShell encoded-command flag candidates |
| XDR | certutil-url | Certutil URL reference |
| XDR | regsvr32-url | Regsvr32 URL reference |
| XDR | rundll32-temp-reference | Rundll32 temporary directory reference |
| XDR | script-host-downloads | Script host references Downloads |
| XDR | rdp-public-destination | Successful RDP port connection to public-classified IP |

Every starter ships with `rule.yml`, `query.kql`, and `cases.yml`. These are detection hypotheses for review, not proven malicious activity. They require the relevant connector, license, schema, and tuning.

```text
detections/
  sentinel/
    failed-sign-ins/
      rule.yml     # metadata, schedule, entities, triage
      query.kql    # native production KQL
      cases.yml    # synthetic input rows + expected result counts
  xdr/
    mshta-remote-content/
      rule.yml
      query.kql
      cases.yml
forge.yml          # named targets (placeholder IDs in public repo)
forge.local.yml    # optional local override, ignored by Git
```

```bash
# Local fixture validation and native datatable query compilation (no KQL execution)
forge test --require-fixtures

# Live synthetic scenario execution using the lab's KQL service (read-only)
forge test --target sentinel-lab --live --rule failed-sign-ins

# Real telemetry schema smoke check, different from synthetic behavioral tests
forge check --target sentinel-lab --live --rule failed-sign-ins
```

Only the live fixture command executes native KQL and compares actual counts to expected. The local CI fixture gate checks structure, fixture coverage and generated queries, not detection effectiveness. More details in [testing](docs/testing.md).

## Connect and deploy

Run `forge setup sentinel` or `forge setup xdr` for local operation. For GitHub Actions, use reviewed target IDs in `forge.yml` in a private deployment repository. Authenticate a dedicated lab identity using Azure CLI or a properly configured Graph/ARM access token. See the [Microsoft setup guide](docs/microsoft-setup.md).

```bash
# Read remote desired vs actual state (no rule writes)
forge plan --target sentinel-lab --online --rule failed-sign-ins

# Apply a disabled rule (live schema check before write)
forge test --target sentinel-lab --live --rule failed-sign-ins
forge deploy --target sentinel-lab --rule failed-sign-ins --apply --confirm sentinel-lab --verify-fixtures
```

Explicit `--allow-enable` is required for any pending enabled rule. `--allow-adopt` is separately required for first-time ownership adoption, with either `--rule` or `--adopt-only` to restrict scope. Imported rules are bound to their original destination; the tool will not create a replacement if the source ID disappears.

## Operations reference

| Command | Purpose |
| --- | --- |
| `forge demo` | Run the fictional end-to-end workflow without a tenant |
| `forge setup sentinel` / `forge setup xdr` | Guided private local target configuration |
| `forge doctor` | Diagnose local config and Azure CLI availability |
| `forge catalog` | See detection platform, severity, enable state, fixtures and import state |
| `forge import sentinel` / `forge import xdr` | Read-only paginated inventory and safe conversion |
| `forge onboard sentinel --from <directory> --all` | Stage compatible local candidates |
| `forge check` | Static metadata and KQL-reference validation |
| `forge test` | Compile fixtures; add `--live --target <name>` to execute |
| `forge plan --target <name> --online` | Remote plan: create, update, adopt, unchanged |
| `forge deploy --target <name> --apply --confirm <name>` | Explicit deployment |

## Safety and CI

- Strict manifests, stable IDs, target fingerprints and source fingerprints. First adoption requires an unchanged compatible candidate and live schema validation.
- Read-only import/plan; no automatic enable, delete or automated response actions.
- Explicit adoption and enable gates; Sentinel ETag, pre-write snapshots, remote recheck; no automatic rollback or cross-rule transaction.
- GitHub PR CI installs dependencies, checks rules, compiles fixture queries and payloads, runs import demos and unit tests. The separate manual deploy workflow supports OIDC, target environment review and explicit write authorization.
- Raw imported rules and pre-write snapshots can contain sensitive tenant detection logic. Default storage is git-ignored under `forge-out/`. Configure a private repo, protected environments and least privilege before use.

## What is not implemented yet

No universal import/adoption of arbitrary native rule types, NRT/continuous scheduling, automated response actions, custom mappings beyond those in the manifest reference, KQL execution engine offline, or automatic rollback. No live cloud compatibility claim; real responses may differ from our fixtures. Unsupported settings are retained as snapshots and require review. The synthetic runner supports trusted single-table pipelines only; multi-table queries and queries using `let`, `join` or `union` must be tested manually. Live tenant acceptance remains a release gate; see [lab checklist](docs/lab-validation.md). The legacy JSON engine was removed from the active release; see [upgrade](UPGRADE.md).

[Onboarding](docs/onboarding.md) · [Testing](docs/testing.md) · [Setup](docs/microsoft-setup.md) · [Manifest](docs/manifest.md) · [Lab validation](docs/lab-validation.md) · [Upgrade](UPGRADE.md) · [Changelog](CHANGELOG.md)
