# Onboard an existing Microsoft detection library

## 1. Read-only inventory

Configure the named lab target and authenticate. Sentinel list requires workspace read and analytics-rule read. XDR list requires Microsoft Graph `CustomDetection.Read.All`; consent and workload permissions may apply.

```bash
forge import sentinel --target sentinel-lab
forge import xdr --target xdr-lab
```

The importer follows the API's pagination links only within the original resource collection, rejects repeats and unexpected endpoints, and caps inventory size. It stops on an unsuccessful page rather than reporting a partial inventory as complete. It has no write method. Alternatively pass `--from-file <complete-api-export.json>` (an array or object with a `value` array).

Default output is a fresh directory beneath `forge-out/imports/`:
```text
inventory.md
inventory.json
raw/00001.json
raw/00002.json
...
candidates/sentinel/<name-id>/{rule.yml,query.kql}
```

A snapshot preserves the complete API object semantically (JSON formatting may differ); it is not a full tenant backup. Explicit `--output` chooses a new directory and never overwrites an existing export. Exports may contain sensitive identities, custom KQL, resource names, and control configurations. Do not put real imports in a public GitHub repo. Unix output directories and raw snapshots are restricted where supported; use appropriate platform access controls.

The built-in demo exports are fictional. They deliberately include compatible, already-managed and unsupported rules.

## 2. Review and stage compatible rules

```bash
forge onboard sentinel --target sentinel-lab --from <printed-import-dir> --all
# Or stage one candidate directory by its exact slug
forge onboard xdr --target xdr-lab --from <printed-import-dir> --rule <candidate-slug>
forge check
```

This is a local operation, **not adoption in the portal**. It refuses local ID/name collisions and does not overwrite existing rules. A native ID (including a non-UUID XDR ID) is kept in `origin.remote_id`; deterministic local UUIDs are used for noncanonical IDs. `origin.target_fingerprint` binds the candidate to the source tenant and workspace, and `origin.source_digest` fingerprints source configuration to protect against drift. Configure the real target before importing. Do not edit the origin binding.

Eligible candidates are strictly round-tripped into the supported manifest:
- Sentinel Scheduled, supported schedules and entities, simple greater-than trigger, no active suppression, supported single-alert and incident configuration, unambiguous ATT&CK mapping.
- XDR scheduled, supported entity(s), enabled/disabled status, no response automation or nonrepresentable populated fields.
- Populated unsupported settings, NRT, Fusion, unknown fields, auto-disabled status, complex mappings, and ambiguous metadata are **review-only**. Some real API defaults may also be rejected conservatively.

Already-owned rules are kept as snapshots rather than creating a second local identity. For review-only rules, use the snapshot for analysis or preserve it separately in a private version-control location. Do not treat a hand-converted rule with a new ID as the same deployed rule.

## 3. Adopt only after reviewing an online plan

Until the first adoption, keep the staged candidate unchanged. The live plan requires the original native rule to still exist with exactly the convertible configuration that was imported; if it changed, re-import/review before replacing the local candidate. The online plan will say ADOPT instead of CREATE.

```bash
# Preview just first-time adoption
forge plan --target sentinel-lab --online --adopt-only

# Approve one candidate first (example includes --allow-enable because source was enabled)
forge deploy --target sentinel-lab --rule <candidate-slug> --apply --confirm sentinel-lab --allow-adopt --allow-enable

# After reviewing and testing the one-rule path, intentionally adopt compatible candidates in bulk
forge deploy --target sentinel-lab --adopt-only --apply --confirm sentinel-lab --allow-adopt --allow-enable
```

First adoption preserves the enabled/disabled state and detection behavior; it stamps the ownership marker in the rule's description. For Sentinel, a PUT with ETag also adds the generated triage guidance to the description; for XDR, a PATCH changes only the rule's top-level description. Preflight verifies the live result schema and snapshots remote configurations. No automatic response, delete, or silent creation is performed. An already-enabled candidate requires the enable gate even to preserve its status.

After a successful adoption, re-run the online plan to check convergence. Future edits of the reviewed native rules can be deployed normally. Keep editing under change control and avoid modifying unsupported settings in the portal; the framework does not promise lossless handling of arbitrary subsequent portal changes. Remote writes are not atomic, the live API could normalize fields, and Graph does not provide a guaranteed compare-and-swap in this tool. Inspect snapshots and the portal if a write returns a failure or the plan disagrees.

## Official references

- [Sentinel List analytics rules](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/list?view=rest-securityinsights-2025-09-01)
- [Microsoft Graph List detectionRule objects (v1.0)](https://learn.microsoft.com/en-us/graph/api/security-rulesroot-list-detectionrules?view=graph-rest-1.0)
- [Graph custom detection update (v1.0)](https://learn.microsoft.com/en-us/graph/api/security-detectionrule-update?view=graph-rest-1.0)
