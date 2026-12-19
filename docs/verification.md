# Local verification for v0.2.0 preview

Verified with Python 3.12.16 in a clean development environment, using the downloaded public main-branch repository as the starting point.

| Check | Result |
| --- | --- |
| Editable package install and `forge --version` | Passed |
| `python -m unittest discover -s tests -t . -q` | 47 passed (19 original, 28 new) |
| `python -m detectionforge test` | 16/16 legacy fixture cases passed |
| `forge check` | 4 native Microsoft manifests passed static lint |
| Offline plan for sentinel-lab | 2 disabled desired rules compiled |
| Offline plan for xdr-lab | 2 disabled desired rules compiled |
| GitHub workflow YAML syntax | Parsed |

The new cloud contract tests use an injected fake transport. They demonstrate create/update/no-op decisions, explicit enable gating, ownership, snapshots, schema preflight, and failure on remote drift; they do not validate real API responses or KQL semantics.

Not yet run: live Microsoft KQL, authenticated Sentinel or XDR deployment, GitHub-hosted Actions, separate Python 3.11/3.13 runtimes, or a licensed production tenant. The preview should not be treated as production-ready.
