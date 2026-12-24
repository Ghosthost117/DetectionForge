# Changelog

## 0.3.1 — Operator experience and detection hardening (preview)

- Two-command offline onboarding: install and `forge demo`. Demonstrates import, staging, validation, fixture compilation and payload generation without credentials.
- Guided `forge setup sentinel|xdr`, private local target overrides, explicit replacement and target diagnostics.
- Hardened legacy-capable sign-ins, credential-failure thresholds, completed PIM role assignments, PowerShell encoded-command candidates and Office child interpreter matching. Stable rule IDs; all 16 remain disabled.
- 112 synthetic KQL scenarios and 63 active unit tests. Offline fixture compilation is not execution; cloud API paths still use mocks in tests.
- Removed historical JSON engine from active project and CI; `python -m detectionforge` now invokes Microsoft CLI. See upgrade instructions before overlaying an existing checkout.
- Credential-free CI runs the demo and compile checks without publishing rule payloads; includes manual OIDC deploy workflow with local override rejection.
- Live Microsoft tenant acceptance and multi-source KQL fixture support remain outstanding.

## 0.3.0-preview — Onboarding and testing

- Read-only Sentinel and XDR rule inventory, validated pagination, full JSON snapshots and Markdown/JSON import review reports.
- Safe conversion of the supported native schema; explicit local staging and destination-bound adoption without duplicate creation. Unsupported settings are preserved for review.
- Operator commands: doctor, catalog/list, plan and test.
- 16 disabled Microsoft sample rules (8 per platform), 54 synthetic KQL test scenarios, editable fixture scaffolds and opt-in live replay.
- Expanded unit tests including a simulated 200-rule import. Fixed CI dependency installation and added fixture/import gates.
- Actual tenant acceptance and real KQL execution remain outstanding.

## 0.2.0-preview — Microsoft detection-as-code

- New `forge` CLI: scaffold, validate, compile, compare, and explicitly deploy Microsoft detection rules.
- Strict YAML manifests with native KQL, stable UUIDs, entity mappings and ATT&CK metadata.
- Scheduled Sentinel and Defender XDR API adapters, optional online schema smoke checks, remote diff, disabled defaults, explicit enable gate, ownership collision detection, local recovery snapshots.
- Credential-free pull request CI and manually dispatched OIDC-based deployment workflow.
- Four disabled Microsoft example detections; setup and manifest documentation.
- Preserve original JSON predicate engine and 16 synthetic regression cases separately.
- Mocked Microsoft contract tests; live lab acceptance testing remains outstanding.
