# Microsoft lab acceptance checklist

**Status: not yet performed against a live tenant.** Unit tests mock Microsoft APIs; compiled synthetic KQL is not an executed detection test. Do not use this preview against production until the following checks are completed.

Use a separate authorized tenant/workspace with the required license, test telemetry, least-privilege identities and protected deployment environment. Record date, release version, platform/API, sanitized results, exceptions and reviewer approval. Do not publish identifiers, raw telemetry, token data, query responses or customer detection logic.

## Read-only validation (repeat for each platform)

- [ ] Run `forge demo` and `forge doctor` before authenticating.
- [ ] Configure the intended lab with `forge setup sentinel` or `forge setup xdr`; authenticate a read-only lab identity as described in [setup](microsoft-setup.md).
- [ ] Run `forge import sentinel --target sentinel-lab` or `forge import xdr --target xdr-lab`. Compare inventory, native IDs and settings with the portal. Confirm no rule was created, modified or enabled.
- [ ] Choose a compatible test rule, review and stage it, then run an online adoption plan. Confirm unsupported rule types remain review-only.
- [ ] Run `forge test --target sentinel-lab --live --rule failed-sign-ins` and `forge test --target xdr-lab --live --rule powershell-encoded` using their respective configured targets. Repeat for all bundled scenarios on each platform; record actual vs expected counts and any service query restrictions.
- [ ] Run `forge check --target sentinel-lab --live --rule failed-sign-ins` (or XDR equivalent); verify required columns, telemetry presence and query cost. Independently review representative real data for false positives and blind spots.

## Disabled deployment in lab only

- [ ] With an authorized scoped write identity, review a single-rule online plan and manually run the disabled-rule apply with exact confirmation and live fixture verification.
- [ ] Inspect the native portal rule, including disabled state, schedule, query and entities. Re-run online plan and verify unchanged.
- [ ] Exercise one explicit existing-rule adoption; confirm native ID remains unchanged and a recovery snapshot exists.
- [ ] Check unauthorized writes are rejected and Sentinel concurrent update protection works. XDR has no guaranteed transactional compare-and-swap; serialize edits.
- [ ] Review recovery snapshots and perform manual restoration of a disposable lab rule.
- [ ] Repeat on the separate OIDC workflow if using CI deployment. Confirm protected environment and approval restrictions; do not use workplace rule snapshots in a public repo.
- [ ] Document failures and remediation before any production rollout.

## Detection references and remaining limitations

- [Sign-in log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs): client classification alone is not proof of Basic authentication; missing or unknown authentication protocol is ambiguous.
- [Entra error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes): credential-validation failure rule deliberately limits scope to 50126 and 50064.
- [Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) and [privileged-account security operations](https://learn.microsoft.com/en-us/entra/architecture/security-operations-privileged-accounts): review actual operation names and categories in your tenant; complete PIM activity may also create duplicate related log events.
- [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table): original image-name metadata helps detect renamed binaries but may be absent or spoofed.
- PowerShell flag matching uses a bounded regex heuristic, not command-line parsing; supported flags and quoting can vary by version.
- The fixture harness accepts a restricted single-table query. Imported queries using joins, unions, lets or other unsupported constructs need independent lab tests; successful import does not imply fixture compatibility.

