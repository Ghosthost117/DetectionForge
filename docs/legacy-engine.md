> Historical README for the original v0.1 offline engine. It intentionally describes the older scope; see the [current README](../README.md).

# DetectionForge

**Detection-as-code validation for enterprise and AI security.**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)](https://www.python.org/) ![Status](https://img.shields.io/badge/status-prototype-blue)

A dependency-free Python lab that treats detection rules like application code: validate definitions, run positive and negative regression cases, check fixture coverage, and fail CI when behavior changes unexpectedly.

## Architecture

```mermaid
flowchart LR
    A[JSON detection rules] --> C[Validation and matching engine]
    B[Synthetic labeled events] --> C
    C --> D[Exact expected vs actual findings]
    C --> E[Per-rule fixture coverage]
    D --> F[CI pass or fail]
    E --> F
```

## Quick start

Run from the repository root with Python 3.11 or newer. No SIEM, API keys or external libraries required.

```bash
python -m detectionforge validate
python -m detectionforge test
python -m detectionforge coverage
python -m unittest discover -s tests -t . -v
```

Example final lines from the fixture runner:

```text
PASS coverage DF-001: 2 positive, 2 same-type negative
PASS coverage DF-002: 1 positive, 3 same-type negative
PASS coverage DF-003: 1 positive, 2 same-type negative
PASS coverage DF-004: 1 positive, 3 same-type negative
16/16 fixture cases passed.
```

## Detection library

| ID | Detection | Severity | Domain |
| --- | --- | --- | --- |
| DF-001 | External inbox forwarding | Medium | Enterprise |
| DF-002 | Risky sign-in without satisfied MFA | High | Enterprise |
| DF-003 | Unauthorized cross-tenant AI document access | Critical | AI |
| DF-004 | Unauthorized AI tool execution | High | AI |

## Example rule

`rules/df-004.json` defines a conjunction of three typed predicates: `event_type == tool_call`, `authorized == false`, and `outcome == allowed`. A denied unauthorized call should not trigger this particular rule. Missing authorization telemetry is not treated as `false`.

## Demonstrate a regression

In a local copy, change the `outcome` condition in `rules/df-004.json` from `allowed` to `denied`. Run `python -m detectionforge test`. The expected and actual findings diverge for both allowed and denied cases, so the command exits nonzero. Revert the change to restore the passing baseline.

## Repository structure

```text
.github/workflows/ci.yml   CI matrix and validation gates
detectionforge/           Python package and CLI
rules/                    Versioned JSON detection definitions
fixtures/cases.json       Labeled synthetic event cases
tests/                    Engine regression tests
docs/                     Security design and illustrative KQL
```

## Engineering decisions

- Strict metadata and predicate validation; no arbitrary code execution in the rule language.
- Exact expected rule-ID comparisons catch both missed and unexpected detections.
- Each rule requires positive and same-event-type negative fixtures.
- CI rejects zero discovered unit tests on every Python version; matrix jobs run independently.
- Read-only CI permissions; no cloud secrets or deployment steps.

## Scope and limitations

This is an offline proof of concept. It evaluates JSON predicates against synthetic normalized events. It does **not** execute KQL, deploy Sentinel rules, perform streaming correlation, establish production detection accuracy, or verify full MITRE coverage. The ATT&CK report is a mapping inventory, not a coverage percentage. The included [KQL references](docs/kql-reference.md) require an actual schema and backend for validation.

See [security design and roadmap](docs/design.md) for trust boundaries and planned integrations. Intended future companion to AgentSentinel; no integration is implemented yet.
