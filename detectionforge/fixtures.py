"""Synthetic KQL test-case compilation and opt-in execution on Microsoft.

Offline validates fixture contracts and emits native KQL; it never pretends to
execute KQL locally. Online executes bounded synthetic result counts.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import math
import re
from pathlib import Path

from .cloud import GRAPH, LOGS
from .microsoft import ForgeError, Rule, COLUMN, duration, read_yaml, require_keys

TYPES = {"string", "datetime", "long", "int", "real", "bool", "dynamic"}
# Trusted single-table fixture queries only. Deliberately not a complete KQL sandbox.
UNSAFE = re.compile(r"\b(join|union|lookup|search|evaluate|invoke|externaldata|cluster|database|table|materialize|let|toscalar|macro-expand)\b", re.I)


@dataclass(frozen=True)
class Case:
    name: str
    expected: int
    query: str


def literal(value, kind):
    if kind == "string" and isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if kind == "datetime" and isinstance(value, str):
        try:
            d = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if d.tzinfo is None:
                raise ValueError
            return "datetime(" + d.isoformat().replace("+00:00", "Z") + ")"
        except ValueError:
            pass
    if kind in ("long", "int") and type(value) is int:
        limit = 2**(31 if kind == "int" else 63)
        if -limit <= value < limit:
            return f"{kind}({value})"
    if kind == "bool" and type(value) is bool:
        return str(value).lower()
    if kind == "real" and type(value) in (int, float) and math.isfinite(value):
        return f"real({value})"
    if kind == "dynamic" and isinstance(value, (dict, list)):
        try:
            return "dynamic(" + json.dumps(value, ensure_ascii=False, allow_nan=False) + ")"
        except (TypeError, ValueError):
            pass
    raise ForgeError(f"Fixture value does not match {kind}")


def compile_cases(rule: Rule) -> list[Case]:
    path = rule.path.with_name("cases.yml")
    if not path.exists():
        return []
    if path.is_symlink():
        raise ForgeError("Symlinked fixture not supported")
    d = read_yaml(path)
    require_keys(d, {"table", "columns", "cases"})
    name, columns, cases = d["table"], d["columns"], d["cases"]
    if not isinstance(name, str) or not COLUMN.fullmatch(name):
        raise ForgeError("Fixture table must be a simple identifier")
    if (not isinstance(columns, dict) or not columns or len(columns) > 64
        or any(not COLUMN.fullmatch(k) or not isinstance(v, str) or v not in TYPES for k, v in columns.items())):
        raise ForgeError("Fixture columns must declare valid Kusto types")
    if not isinstance(cases, list) or not 2 <= len(cases) <= 100:
        raise ForgeError("Provide 2–100 positive/negative test cases")
    # Require a literal leading source table. Replace, rather than shadow, it.
    query = re.sub(r"(?m)^\s*//[^\n]*\n", "", rule.query).lstrip()
    first = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?=\|)", query)
    if not first or first.group(1) != name:
        raise ForgeError("Fixture execution supports a single leading source table matching cases.yml")
    rest = query[first.end():].rstrip().rstrip(";").rstrip()
    lint = re.sub(r"""(?m)//[^\n]*|'(?:''|\\.|[^'\\])*'|"(?:\\.|[^"\\])*" """.strip(), "", rest)
    if ";" in lint or UNSAFE.search(lint):
        raise ForgeError("Fixture pipeline may not reference other data sources or statements")
    fields = ", ".join(f"{k}:{v}" for k, v in columns.items())
    out, seen = [], set()
    for case in cases:
        if not isinstance(case, dict):
            raise ForgeError("Each fixture case must be a mapping")
        require_keys(case, {"name", "expected", "rows"})
        label, expected, rows = case["name"], case["expected"], case["rows"]
        if not isinstance(label, str) or not label.strip() or label in seen:
            raise ForgeError("Fixture names must be unique nonempty strings")
        seen.add(label)
        if type(expected) is not int or not 0 <= expected <= 10000:
            raise ForgeError("expected must be a nonnegative integer result count")
        if not isinstance(rows, list) or not 1 <= len(rows) <= 200:
            raise ForgeError("Fixture rows must contain 1–200 synthetic records")
        values = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != set(columns):
                raise ForgeError(f"{label}: row must contain exactly the declared columns")
            values.extend(literal(row[k], kind) for k, kind in columns.items())
        q = f"datatable({fields})[\n" + ",\n".join(values) + "\n]\n" + rest + "\n| summarize ForgeCount=count()"
        if len(q) > 131072:
            raise ForgeError("Compiled fixture exceeds 128 KiB")
        out.append(Case(label, expected, q))
    if not any(c.expected == 0 for c in out) or not any(c.expected > 0 for c in out):
        raise ForgeError("Require both positive and negative fixtures")
    return out


def execute_case(client, rule: Rule, case: Case) -> int:
    if rule.platform == "sentinel":
        workspace = client.target.get("workspace_id")
        if not workspace:
            raise ForgeError("Fixture execution requires Sentinel workspace_id")
        result = client.call("POST", f"{LOGS}/v1/workspaces/{workspace}/query", LOGS,
                             {"query": case.query, "timespan": duration(rule.manifest["lookback_minutes"])},
                             headers={"Prefer": "wait=45"})
        if result.get("error"):
            raise ForgeError("Partial or failed fixture query")
        primary = [t for t in result.get("tables", []) if t.get("name") == "PrimaryResult"]
        if len(primary) != 1:
            raise ForgeError("Expected one fixture result table")
        t = primary[0]
        if [c.get("name") for c in t.get("columns", [])] != ["ForgeCount"] or len(t.get("rows", [])) != 1:
            raise ForgeError("Unexpected fixture result schema")
        row = t["rows"][0]
        value = row[0] if isinstance(row, list) and len(row) == 1 else None
    else:
        result = client.call("POST", GRAPH + "/v1.0/security/runHuntingQuery", GRAPH,
                             {"Query": case.query, "Timespan": duration(rule.manifest["frequency_minutes"])})
        if result.get("error"):
            raise ForgeError("Failed XDR fixture query")
        rows = result.get("results", [])
        value = rows[0].get("ForgeCount") if len(rows) == 1 and isinstance(rows[0], dict) else None
    if type(value) is not int or value < 0:
        raise ForgeError("Unexpected fixture count")
    return value


def run_cases(rules, client=None, require=False, include_kql=False):
    rows, missing = [], []
    for rule in rules:
        try:
            cases = compile_cases(rule)
        except ForgeError as exc:
            raise ForgeError(f"{rule.platform}/{rule.slug}: {exc}") from exc
        if not cases:
            missing.append(f"{rule.platform}/{rule.slug}")
        for case in cases:
            row = {"platform": rule.platform, "rule": rule.slug, "case": case.name,
                   "expected": case.expected}
            if client is None:
                row["status"] = "compiled"
            else:
                try:
                    actual = execute_case(client, rule, case)
                    row.update(actual=actual, status="pass" if actual == case.expected else "fail")
                except ForgeError as exc:
                    row.update(status="error", error=str(exc))
            if include_kql:
                row["query"] = case.query
            rows.append(row)
    if require and missing:
        raise ForgeError("Missing fixtures: " + ", ".join(missing))
    if not rows:
        raise ForgeError("No synthetic fixture cases selected")
    return {"mode": "live synthetic KQL" if client else "offline fixture compilation",
            "cases": rows, "missing": missing,
            "passed": not any(r["status"] in ("fail", "error") for r in rows)}
