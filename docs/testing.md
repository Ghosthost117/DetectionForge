# Testing detections

DetectionForge separates three checks instead of claiming one test proves detection accuracy.

1. **Static check:** `forge check` validates manifest fields and lightweight references to required columns. It is not a full KQL parser.
2. **Synthetic fixture replay:** `forge test` validates fixture shape and compiles the exact native rule's pipeline with a synthetic `datatable` replacing the leading physical table. Use `--live --target <profile>` to ask the real KQL service to run these queries and compare observed result counts with expected counts. No direct rule writes are made.
3. **Telemetry schema check:** `forge check --live --target <profile>` executes the actual detection query with a bounded returned result in the lab. It checks required output columns, not accuracy, expected alert volume or timestamp/ReportId correspondence.

## Fixture authoring

Each `cases.yml` declares the leading table named by the rule, typed columns used by the query, and cases containing synthetic rows plus expected counts.

Example:
```yaml
table: DeviceProcessEvents
columns:
  Timestamp: datetime
  ReportId: long
  DeviceId: string
  DeviceName: string
  FileName: string
  ProcessCommandLine: string
cases:
  - name: remote reference
    expected: 1
    rows:
      - Timestamp: '2026-01-15T12:00:00Z'
        ReportId: 1
        DeviceId: lab-device
        DeviceName: lab-host
        FileName: mshta.exe
        ProcessCommandLine: 'mshta.exe https://example.invalid/demo'
  - name: local content
    expected: 0
    rows:
      - Timestamp: '2026-01-15T12:00:00Z'
        ReportId: 2
        DeviceId: lab-device
        DeviceName: lab-host
        FileName: mshta.exe
        ProcessCommandLine: 'mshta.exe local.hta'
```

These cases use invented identifiers, reserved example domains and documentation IPs. The runner requires at least one positive and one negative case for each tested manifest and validates exact row schemas, types, duplicate names and bounds. It appends a native `summarize ForgeCount=count()` and uses the actual API's row count result. `--include-kql --json` exposes locally compiled KQL for review.

The five hardened rules add scenario coverage for client classifications, credential-failure codes, completed PIM actions, flag token boundaries, and original process metadata. The regex unit test checks only the expression in Python, not the Kusto runtime.

The fixture compiler is intentionally limited to a single leading table and a restricted pipeline. It rejects common multi-source/control constructs, but is not a security sandbox. Execute only trusted, reviewed KQL in isolated labs. Advanced KQL may require separate manual tests. Live synthetic query execution, including datatable support in each service/tenant, is not yet acceptance tested.

## Commands

```bash
forge test --require-fixtures
forge test --platform xdr --rule mshta-remote-content --json --include-kql
forge test --target xdr-lab --rule mshta-remote-content --live
forge check --target xdr-lab --rule mshta-remote-content --live
```

Local compilation labels results COMPILED, never PASS for native behavioral tests. Live results are PASS/FAIL/ERROR and exit nonzero on mismatch or API error. A rule without fixtures is listed as missing; `--require-fixtures` makes it an error. CI tests bundled fixtures but allows staged imported rules to lack fixtures initially. Add custom positive/negative cases before changing imported logic.

For a deployment where pending rules all have fixtures, add `--verify-fixtures` with `--apply` to require passing live synthetic cases before any write.

The offline unit suite exercises fixture generation, result interpretation, wrong/missing schemas and simulated remote state. The 112 scenarios expand starter detections with threshold boundaries and mixed benign/suspicious events, but do not establish field availability, security efficacy, performance or positive predictive value in real telemetry.

## References

- [Kusto datatable operator](https://learn.microsoft.com/en-us/kusto/query/datatable-operator)
- [Defender XDR advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- [Log Analytics Logs Query API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format)
- [Microsoft Graph hunting query API](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)
