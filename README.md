# AgentSentinel

A local, dependency-free detection engineering lab for multi-tenant AI assistants. **Prototype / v0.1 starter**, not a production security control.

## Quick start

Requires Python 3.11+. No cloud account, API keys or model provider required.

```sh
python -m unittest discover -s tests -v
python -m agentsentinel fixtures/demo.jsonl
```

The demo yields four findings: an indirect injection signal, a denied unauthorized tool call, a correlated session alert, and a critical cross-tenant document access. The benign document access produces no finding. All telemetry is synthetic.

## Design

```mermaid
flowchart LR
  A[Trusted application audit emitter] --> B[JSONL replay and validation]
  B --> C[Policy and signal rules]
  C --> D[Session correlation]
  D --> E[Structured findings]
  E -. Future .-> F[Analyst-approved response]
```

Implemented components are B–E. The emitter is represented by fixtures; response is not implemented.

| Rule | Evidence | Severity | Analyst next step |
|---|---|---|---|
| DOC_SCOPE | Authorization or tenant mismatch | Medium if denied; critical if allowed | Verify authorization and data access records; scope affected resources |
| TOOL_SCOPE | Unauthorized tool invocation | Medium if denied; critical if allowed | Verify execution and downstream effects |
| INJECTION_USER / DOCUMENT | Upstream heuristic signal | Low | Review sanitized context, tool activity and authorization decisions |
| IDENTITY_ANOMALY | Upstream unfamiliar sign-in signal | Low | Verify identity provider logs and session history |
| SESSION_FUSION | Two or more distinct rule types within 10 minutes | High | Review evidence together and prioritize investigation |

## Tradeoffs and limitations

- Content and identity signals are **simulated upstream flags**, not classifiers. Prompt injection detection accuracy is not evaluated.
- Authorization fields must originate from trusted policy and audit services, never user or model input. This offline replay does not enforce access control.
- Tenant equality assumes a strict isolation model; intentionally shared resources would require explicit authorization context.
- An allowed audit event is not by itself proof of disclosure. Verify delivery and downstream effects.
- Session correlation uses a fixed 10-minute event-time window and distinct rule types, not a calibrated risk model. Two weak signals can create noise.
- Batch replay sorts events and keeps session state in memory; no production streaming, durable storage, authentication, live integration or containment.
- Findings omit raw prompts, documents and credentials. Even synthetic IDs should be treated as potentially sensitive in a real system.

## Roadmap

- [ ] Implement a fictional API and enforce tenant authorization before retrieval and tool execution.
- [ ] Emit server-side audit decisions and replay tests from the actual API.
- [ ] Add rule metadata, labeled positive/negative datasets, and regression metrics.
- [ ] Add a bounded streaming correlator with late-event handling and state expiration.
- [ ] Add simulated analyst-approved containment with idempotency and audit logging.
- [ ] Run CI in the published repository; pin reviewed action revisions before production use.

See [threat model](docs/threat-model.md). Reference: [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html).
