# DetectionForge

**Microsoft Sentinel & Defender XDR detection as code. Easy as 1-2-3.**

[![DetectionForge CI](https://github.com/Ghosthost117/DetectionForge/actions/workflows/ci.yml/badge.svg)](https://github.com/Ghosthost117/DetectionForge/actions/workflows/ci.yml) [![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/) ![Release](https://img.shields.io/badge/release-v0.2.0--preview-orange)

Stop maintaining detections through portal-only changes. Write native KQL, validate detection metadata, review changes in GitHub, then deploy the same versioned rule to a controlled Microsoft security environment.

| 1 — Author | 2 — Validate | 3 — Deploy |
| --- | --- | --- |
| `forge new` | `forge check` | `forge deploy` |
| KQL + a small YAML file | Local validation and optional cloud smoke checks | Dry-run first; explicit approval for writes |

> **Preview release.** Offline behavior and mocked cloud API contracts are tested. Live Microsoft tenant compatibility has not yet been validated; use a disposable lab first. Starter rules are disabled and require tuning.

## Try in three commands

Fork or clone this repository, open its root, and install once using Python 3.11+:

```bash
python -m pip install -e .
```

Then:

```bash
# 1. Create a rule
forge new sentinel suspicious-sign-in

# 2. Edit its query.kql and rule.yml, then validate
forge check

# 3. Compile a deployment plan without Azure access
forge deploy --target sentinel-lab --rule suspicious-sign-in --json
```

Have an existing query? Copy its KQL while scaffolding metadata: `forge new sentinel my-rule --query existing.kql`. Review the generated schedule and entity mapping. This does not adopt an existing deployed cloud rule.

For Defender XDR, use `forge new xdr my-custom-detection` and deploy to `xdr-lab`. In an empty directory, `forge init` scaffolds target placeholders and two disabled starting rules.

Example terminal output (local; not a live deployment):

```text
PASS sentinel/failed-sign-ins
PASS sentinel/privileged-role-membership
PASS xdr/mshta-remote-content
PASS xdr/office-spawns-shell
4 rules passed. Static lint only; KQL has not been executed.
```

## What a detection looks like

Every rule lives in its own folder. No custom query DSL, ARM template hand-editing or Graph request-body authoring.

```text
detections/
  sentinel/
    failed-sign-ins/
      rule.yml        # identity, title, schedule, entities, ATT&CK, triage
      query.kql       # the actual KQL
  xdr/
    mshta-remote-content/
      rule.yml
      query.kql
forge.yml             # explicit named tenant/workspace targets
```

A Sentinel rule uses ordinary KQL:

```kusto
SigninLogs
| where ResultType != "0"
| summarize FailedAttempts=count(), LastSeen=max(TimeGenerated) by IPAddress
| where FailedAttempts >= 10
| project TimeGenerated=LastSeen, IPAddress, FailedAttempts
```

Its YAML provides metadata. `forge new` generates the UUID and all required fields for you, including an initially disabled state. See the [working manifest](detections/sentinel/failed-sign-ins/rule.yml). Keep its UUID immutable for subsequent deployments.

## Connect your tenant once

Edit the relevant named target in `forge.yml`. Sentinel requires the tenant, subscription, resource group, workspace name and Log Analytics workspace GUID. XDR requires the tenant GUID. Never put tokens or client secrets in this file.

Authenticate a dedicated lab identity, for example an Azure CLI session or an Entra workload identity with the correct permissions. The [setup guide](docs/microsoft-setup.md) explains identity, scope, GitHub OIDC and the permission differences between platforms.

```bash
# Optional live KQL smoke check; verifies the output schema in the lab
forge check --target sentinel-lab --live

# Remote diff, no rule writes
forge deploy --target sentinel-lab --online

# Explicitly create or update disabled rules after a live query schema check
forge deploy --target sentinel-lab --apply --confirm sentinel-lab
```

To enable a rule, review its KQL and telemetry, set `enabled: true` in YAML, review a new plan, and explicitly add `--allow-enable` at apply time. This is never done automatically. You can select an individual rule with `--rule failed-sign-ins`.

```mermaid
flowchart LR
  A[Native KQL + YAML] --> B[Pull request]
  B --> C[Offline validation and tests]
  C --> D[Named lab target]
  D --> E[Online diff]
  E --> F[Live query schema check]
  F --> G[Approved apply]
  G --> H[Sentinel ARM API]
  G --> I[Defender XDR Microsoft Graph]
```

## Supported capabilities

| | Sentinel | Defender XDR |
| --- | --- | --- |
| Native query | KQL | Advanced hunting KQL |
| Detection type | Scheduled analytics rule | Scheduled custom detection |
| Rule schema | YAML + KQL | YAML + KQL |
| Entity mappings | Account, IP, host | Device, account, mailbox |
| Offline plan | Yes | Yes |
| Remote diff | ARM | Graph v1.0 |
| Live query smoke check | Log Analytics | Graph hunting |
| Create/update | ARM 2025-09-01 | Graph v1.0 |
| Automatic deletions or response actions | No | No |

Static validation detects missing fields, malformed metadata, duplicate UUIDs, invalid schedules and missing references to required columns. Live schema checks execute the KQL with a bounded returned result and verify returned columns. Neither proves detection accuracy, confirms the original event's timestamp/ReportId pairing, nor guarantees acceptable alert volume.

## Starter detections

All are disabled. Tune in a lab and confirm data sources before using these as security controls.

| Platform | Detection | ATT&CK |
| --- | --- | --- |
| Sentinel | Repeated failed Entra sign-ins by IP | T1110 |
| Sentinel | Entra directory role membership added | T1098.003 |
| XDR | MSHTA references remote content | T1218.005 |
| XDR | Office application launches an interpreter | T1059 |

## GitHub integration

- **Pull requests:** the CI workflow validates all Microsoft rules, produces offline deployment-plan artifacts and runs the preserved regression suite. No tenant credentials are needed.
- **Deployment:** a separate manual workflow reads the target from a protected GitHub environment. It defaults to a remote plan, checks the live schema before writes, and requires a separate enable flag.
- **Recovery:** previous managed-rule objects are saved under the ignored `forge-out/backups/` directory before applying changes. The manual CI workflow retains these snapshots for seven days.

Configure environment approvals and branch protection in your own repository; YAML alone cannot enforce organization approval rules.

## Guardrails

- Offline by default; no Microsoft token or write access needed.
- Stable rule IDs and ownership markers prevent overwriting unrelated rules.
- Explicit named target + tenant check, live workspace verification for Sentinel.
- Refuse XDR rules with existing response automation; no response actions created.
- Remote recheck before each write; ETag supplied for Sentinel updates.
- Preflight every pending rule before writing; no retries or automatic deletes.
- No raw hunting/log records are printed or persisted.
- No automatic rollback or transaction across rules; inspect snapshots and remote state if any write fails.

## Testing

```bash
python -m unittest discover -s tests -t . -v
python -m detectionforge test
forge check
```

The original dependency-free JSON predicate engine remains available through `python -m detectionforge`. It is a separate illustrative regression lab, not a KQL emulator. See [legacy engine documentation](docs/legacy-engine.md).

## What comes next

1. Test and record an actual disabled Sentinel and XDR deployment in isolated tenants.
2. Import existing portal rules with a lossless mapping and explicit adoption workflow.
3. Add KQL-positive/negative fixtures, alert-volume replay and threshold-based quality gates.
4. Expand support for NRT/continuous rules, entity mappings and safe recovery.

Documentation: [Microsoft setup](docs/microsoft-setup.md) · [Manifest reference](docs/manifest.md) · [Changelog](CHANGELOG.md)
