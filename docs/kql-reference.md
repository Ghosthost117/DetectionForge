> Historical illustrative queries for the normalized v0.1 JSON engine. Native Microsoft examples now live in [detections](../detections/).

# Illustrative KQL translations

These queries target an **imaginary normalized table** `DetectionForgeEvents_CL` with the column names/types represented below. They are reference translations, not tested KQL or ready-to-import Sentinel analytics rules. Actual Sentinel tables require environment-specific normalization and query execution tests. The offline runner executes only JSON conditions.

```kusto
// DF-001: external inbox forwarding
DetectionForgeEvents_CL
| where event_type == "mail_rule" and operation in ("create", "update")
| where outcome == "allowed" and external_destination == true
```

```kusto
// DF-002: risky sign-in without satisfied MFA
DetectionForgeEvents_CL
| where event_type == "sign_in" and risk_level == "high"
| where mfa_satisfied == false and outcome == "allowed"
```

```kusto
// DF-003: unauthorized cross-tenant document access
DetectionForgeEvents_CL
| where event_type == "document_access" and cross_tenant == true
| where authorized == false and outcome == "allowed"
```

```kusto
// DF-004: unauthorized AI tool execution
DetectionForgeEvents_CL
| where event_type == "tool_call" and authorized == false and outcome == "allowed"
```

Use explicitly typed nullable boolean columns and verify missing-value behavior when building a real schema. Do not infer compromise from a risk signal alone.

References: [Kusto where operator](https://learn.microsoft.com/en-us/kusto/query/where-operator), [MITRE ATT&CK T1114.003](https://attack.mitre.org/techniques/T1114/003/).
