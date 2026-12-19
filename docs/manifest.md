# Rule manifest reference

Run `forge new sentinel my-rule` or `forge new xdr my-rule` first. Use the generated `rule.yml` next to `query.kql`. Filenames and platform folders are fixed, and IDs stay stable. YAML keys are strict.

| Field | Required | Meaning |
| --- | --- | --- |
| id | both | UUID, generated once |
| platform | both | sentinel or xdr |
| name | both | Display name |
| description | both | Purpose, expected benign behavior |
| severity | both | informational, low, medium, high |
| enabled | both | true or false; default false |
| frequency_minutes | both | Sentinel 5–20160; XDR 60, 180, 720, 1440 |
| lookback_minutes | Sentinel only | Frequency to 20160 minutes |
| threshold | Sentinel only | Alert when number of query results is greater than this number; 0 means any result |
| entities | both | one to three Sentinel mappings or one XDR mapping |
| attack | both | list of tactic/technique mappings, or [] |
| response | both | Plain-text analyst investigation guidance, never executable automation |

Mappings in this release:
- Sentinel `account` -> Account / AadUserId (Entra object ID); `ip` -> IP / Address; `host` -> Host / HostName.
- XDR `device` -> host device ID (DeviceId), `account` -> account Entra ID, `mailbox` -> mailbox primary address. Use identifiers that the selected table and alert schema support.

Return `TimeGenerated` and the mapped columns in Sentinel. For XDR return the original `Timestamp` and `ReportId` from the same event and a strong impacted entity identifier (including `DeviceId` for endpoint detections). Static lint checks references, not output; even a live schema check cannot prove the original event association.

ATT&CK tactic names and technique ID syntax are validated, but actual ATT&CK relationships and coverage are not. Reference mappings should be reviewed by a detection engineer.

Example XDR manifest:

```yaml
id: 12345678-1234-4321-1234-123456789012
platform: xdr
name: Office launches interpreter
description: Review unexpected Office child processes.
severity: medium
enabled: false
frequency_minutes: 60
entities:
  - type: device
    column: DeviceId
attack:
  - tactic: Execution
    techniques:
      - T1059
response: Inspect the document source and process lineage.
```

The YAML metadata and KQL are translated into a Sentinel scheduled rule or a Microsoft Graph v1.0 detectionRule. No automatic isolation, remediation, delete, universal adoption, continuous frequency, advanced scheduling, or full KQL parser is implemented in this preview.

## Imported rule metadata (v0.3)

Compatible import candidates carry an `origin` mapping with the native remote ID, target fingerprint and source digest. Keep these immutable. XDR also supports optional `alert_title` and `alert_description` for separate native alert metadata. The initial adoption checks the original source and never creates a replacement if the source rule is missing. See [onboarding](onboarding.md). New rules continue to use stable generated UUIDs and disabled defaults.

The optional `cases.yml` contract appears in [testing](testing.md).
