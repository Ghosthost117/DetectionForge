# Local verification — DetectionForge v0.3.0-preview

The previous v0.2.0-preview archive was used as the baseline. This release was checked locally with Python 3.12.16 and installed PyYAML.

| Check | Result |
| --- | --- |
| Editable package install and `forge --version` | 0.3.0 |
| Unit suite (original and Microsoft) | 72 passed |
| Original offline JSON predicate regression | 16/16 passed |
| `forge check` | 16 native Microsoft manifests passed static lint |
| `forge test --require-fixtures` | 54 scenarios compiled, 0 bundled rules missing fixtures |
| `forge plan --target sentinel-lab` | 8 disabled native payloads compiled |
| `forge plan --target xdr-lab` | 8 disabled native payloads compiled |
| Sentinel fictional API import | 3 original snapshots: 1 candidate, 2 review |
| XDR fictional API import | 3 original snapshots: 1 candidate, 1 review, 1 already managed |
| Simulated multi-page import | 200 rules over 2 pages, 200 snapshots and candidates |
| Adopt/enable gates, source drift, no duplicate creation, ETag, malformed/paged records, unknown settings | Mocked contract tests passed |
| Workflow YAML | Parsed; Python setup version and dependency install steps verified |

The mock transports never contact a tenant. The fixture compiler checks types and constructs native KQL with synthetic literal data; it does not execute KQL offline. Real API authentication, schema, payload normalization, list pagination and KQL syntax/behavior still require lab acceptance testing. The GitHub-hosted runners and Python 3.11/3.13 matrix have not been run from this workspace.

No cloud rule was imported or deployed against a real tenant. No GitHub repository was changed automatically.
