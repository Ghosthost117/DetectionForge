> Historical design of the original offline JSON predicate engine (v0.1). For the Microsoft v0.2 preview, see [setup](microsoft-setup.md).

# Design and trust boundaries

DetectionForge is an offline CI validation tool, not a SIEM. Rules are declarative JSON. All predicates are ANDed; `eq` compares an exact typed value, and `in` checks typed membership. No arbitrary rule code or expressions are executed. Fields must belong to the normalized schema in `engine.py`. Missing or wrong-type fields never match; a production pipeline must separately surface missing telemetry as a data-quality issue.

Fixtures specify exact expected rule IDs, including the empty list for benign cases. Every rule requires at least one expected positive and one same-event-type negative fixture. The gate measures fixture coverage only, not attack coverage or real precision/recall. A missing negative is a failure even if all provided cases pass.

## Security boundaries

- Rules and fixtures are both untrusted proposed changes. A reviewer must evaluate both; a contributor could edit expected results to conceal a regression. Protect the main branch and require independent review and successful CI before merging; these are recommended repository settings, not automatically enabled.
- Pull requests execute code on an isolated hosted runner with read-only repository token permissions, no deployment credentials, and checkout credential persistence disabled. Do not switch to privileged `pull_request_target` execution for untrusted code.
- Action major tags are used for starter convenience; production should pin reviewed immutable commit SHAs and manage updates.
- The engine assumes upstream authorization and MFA signals are trustworthy. No live log source is integrated. Never use real employee data or employer-owned detections in this lab.
- ATT&CK mappings are analyst annotations, not proof of coverage; only the external inbox-forwarding rule is mapped here. AI-specific rules are intentionally unmapped in v0.1.0.

## Next steps

1. Normalize real, authorized lab telemetry; measure missing-field rates.
2. Introduce separate KQL execution tests on a disposable workspace, with fixture replay and comparison against offline results.
3. Add deployment planning and a read-only inventory diff before enabling any write operations.
4. Add approval gates, least-privilege deployment identity, rollback and post-deployment health checks.
5. Add AgentSentinel integration through an explicit event schema adapter and contract tests.
