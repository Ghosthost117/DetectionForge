"""Microsoft detection manifests, starter rules, static checks and API payloads."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import uuid
import hashlib
import json

import yaml


class ForgeError(Exception):
    """An actionable, safe-to-display configuration or deployment error."""


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ForgeError("YAML mapping keys must be strings")
            if key in result:
                raise ForgeError(f"Duplicate YAML key: {key}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def read_yaml(path: Path) -> dict:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=StrictLoader)
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise ForgeError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ForgeError(f"{path}: expected a YAML mapping")
    return data


PLATFORMS = ("sentinel", "xdr")
SEVERITIES = ("informational", "low", "medium", "high")
SLUG = re.compile(r"[a-z][a-z0-9-]{1,63}")
REMOTE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SHA256 = re.compile(r"[a-f0-9]{64}")
COLUMN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution",
    "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
    "Discovery", "LateralMovement", "Collection", "CommandAndControl",
    "Exfiltration", "Impact",
}
# Deliberately small set of well-understood mappings. Expand only after testing.
SENTINEL_ENTITY = {
    "account": ("Account", "AadUserId"),
    "ip": ("IP", "Address"),
    "host": ("Host", "HostName"),
}
XDR_ENTITY = {
    "device": ("hosts", "deviceIdColumn"),
    "account": ("accounts", "aadUserIdColumn"),
    "mailbox": ("mailboxes", "primaryAddressColumn"),
}


def require_keys(data: dict, required: set, optional: set = frozenset()) -> None:
    unknown = set(data) - required - optional
    missing = required - set(data)
    if unknown or missing:
        raise ForgeError(f"Missing keys: {', '.join(sorted(missing)) or 'none'}; "
                         f"unknown keys: {', '.join(sorted(unknown)) or 'none'}")


def string(value, name, limit=1024):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ForgeError(f"{name} must be non-empty text (max {limit} characters)")
    return value


def guid(value, name):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError
    except (ValueError, AttributeError):
        raise ForgeError(f"{name} must be a canonical lowercase UUID") from None
    return value


def target_fingerprint(target: dict) -> str:
    """Stable binding to the actual destination, not a mutable profile name."""
    keys = ("platform", "tenant_id", "subscription_id", "resource_group", "workspace", "workspace_id")
    return hashlib.sha256(json.dumps({k: str(target[k]).lower() for k in keys if k in target},
                                    sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def duration(minutes: int) -> str:
    if minutes % 1440 == 0:
        return f"P{minutes // 1440}D"
    if minutes % 60 == 0:
        return f"PT{minutes // 60}H"
    return f"PT{minutes}M"


def integer(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ForgeError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class Rule:
    path: Path
    manifest: dict
    query: str

    @property
    def id(self):
        return self.manifest["id"]

    @property
    def origin(self):
        return self.manifest.get("origin")

    @property
    def remote_id(self):
        return self.origin["remote_id"] if self.origin else self.id

    @property
    def platform(self):
        return self.manifest["platform"]

    @property
    def enabled(self):
        return self.manifest["enabled"]

    @property
    def marker(self):
        return f"[DetectionForge:{self.id}]"

    @property
    def slug(self):
        return self.path.parent.name

    @property
    def required_columns(self):
        cols = {e["column"] for e in self.manifest["entities"]}
        if self.platform == "sentinel":
            cols.add("TimeGenerated")
        else:
            cols.update(("Timestamp", "ReportId"))
            if self.manifest["entities"][0]["type"] == "device":
                cols.add("DeviceId")
        return cols


def validate_rule(path: Path) -> Rule:
    if path.is_symlink() or path.parent.is_symlink():
        raise ForgeError("Symlinked rule manifests are not supported")
    d = read_yaml(path)
    require_keys(d, {"id", "platform", "name", "description", "severity", "enabled",
                     "frequency_minutes", "entities", "attack", "response"},
                 {"lookback_minutes", "threshold", "origin", "alert_title", "alert_description"})
    guid(d["id"], "id")
    if "origin" in d:
        origin = d["origin"]
        if not isinstance(origin, dict):
            raise ForgeError("origin must be a source binding")
        require_keys(origin, {"remote_id", "target_fingerprint", "source_digest"})
        if not isinstance(origin["remote_id"], str) or not REMOTE_ID.fullmatch(origin["remote_id"]):
            raise ForgeError("Invalid imported remote ID")
        if any(not isinstance(origin[k], str) or not SHA256.fullmatch(origin[k])
               for k in ("target_fingerprint", "source_digest")):
            raise ForgeError("Invalid source fingerprint")
    for key in ("alert_title", "alert_description"):
        if key in d:
            string(d[key], key, 512 if key == "alert_description" else 150)

    platform = d["platform"]
    if platform not in PLATFORMS or path.parent.parent.name != platform:
        raise ForgeError("platform must match the sentinel/ or xdr/ directory")
    if not SLUG.fullmatch(path.parent.name):
        raise ForgeError("Invalid slug; use lower-case letters, numbers and hyphens")
    string(d["name"], "name", 150)
    string(d["description"], "description", 512)
    string(d["response"], "response", 1024)
    if "[DetectionForge:" in d["description"]:
        raise ForgeError("description must not contain a reserved ownership marker")
    if d["severity"] not in SEVERITIES:
        raise ForgeError(f"severity must be one of {', '.join(SEVERITIES)}")
    if type(d["enabled"]) is not bool:
        raise ForgeError("enabled must be true or false")
    frequency = integer(d["frequency_minutes"], "frequency_minutes", 5, 20160)
    if platform == "sentinel":
        require_keys(d, {"id", "platform", "name", "description", "severity", "enabled",
                         "frequency_minutes", "entities", "attack", "response",
                         "lookback_minutes", "threshold"}, {"origin"})
        integer(d["lookback_minutes"], "lookback_minutes", frequency, 20160)
        integer(d["threshold"], "threshold", 0, 10000)
    elif frequency not in (60, 180, 720, 1440) or "threshold" in d or "lookback_minutes" in d:
        raise ForgeError("XDR supports 60, 180, 720 or 1440 minutes; no Sentinel lookback/threshold")

    entities = d["entities"]
    if not isinstance(entities, list) or not 1 <= len(entities) <= (1 if platform == "xdr" else 3):
        raise ForgeError("Specify one XDR entity or one to three Sentinel entities")
    seen = set()
    allowed = SENTINEL_ENTITY if platform == "sentinel" else XDR_ENTITY
    for e in entities:
        if not isinstance(e, dict):
            raise ForgeError("Each entity must be a mapping")
        require_keys(e, {"type", "column"})
        if not isinstance(e["type"], str) or e["type"] not in allowed or e["type"] in seen:
            raise ForgeError(f"Unsupported or duplicate entity; allowed: {', '.join(allowed)}")
        if not isinstance(e["column"], str) or not COLUMN.fullmatch(e["column"]):
            raise ForgeError("Entity column must be a simple KQL identifier")
        seen.add(e["type"])
        # DeviceId is mandatory for endpoint detections, not a friendly alias.
        if platform == "xdr" and e["type"] == "device" and e["column"] != "DeviceId":
            raise ForgeError("XDR device mapping requires DeviceId")

    attack = d["attack"]
    if not isinstance(attack, list):
        raise ForgeError("attack must be a list of tactic/techniques mappings (may be empty)")
    seen = set()
    for item in attack:
        if not isinstance(item, dict):
            raise ForgeError("Each ATT&CK entry must be a mapping")
        require_keys(item, {"tactic", "techniques"})
        tactic = item["tactic"]
        if not isinstance(tactic, str) or tactic not in TACTICS or tactic in seen:
            raise ForgeError("Unknown or duplicate ATT&CK tactic")
        seen.add(tactic)
        techniques = item["techniques"]
        if (not isinstance(techniques, list) or not techniques or
                any(not isinstance(t, str) or not TECHNIQUE.fullmatch(t) for t in techniques)
                or len(set(techniques)) != len(techniques)):
            raise ForgeError("techniques must contain distinct MITRE technique IDs")

    kql = path.with_name("query.kql")
    if kql.is_symlink():
        raise ForgeError("Symlinked KQL is not supported")
    try:
        query = kql.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise ForgeError(f"Cannot read {kql}") from exc
    # Lightweight lint only: ignore line comments and quoted string literals.
    code = re.sub(r"""(?m)//[^\n]*|'(?:''|\\.|[^'\\])*'|"(?:\\.|[^"\\])*" """.strip(), "", query)
    if not code.strip() or len(query) > 32768:
        raise ForgeError("query.kql is empty or exceeds 32 KiB of text")
    if re.search(r"(?m)^\s*\.", code):
        raise ForgeError("Kusto management commands are not supported")
    rule = Rule(path, d, query)
    missing = sorted(c for c in rule.required_columns if not re.search(rf"\b{re.escape(c)}\b", code))
    if missing:
        raise ForgeError(f"KQL does not reference expected column(s): {', '.join(missing)}")
    return rule


def load_rules(root: Path) -> list[Rule]:
    directory = root / "detections"
    paths = sorted(directory.glob("*/*/rule.yml"))
    if not paths:
        raise ForgeError("No detections found. Run forge init or forge new first.")
    # Fail for malformed folder layouts and orphan query files, not just silently skip.
    all_manifests = set(directory.rglob("rule.yml"))
    all_queries = set(directory.rglob("query.kql"))
    if set(paths) != all_manifests or {p.with_name("query.kql") for p in paths} != all_queries:
        raise ForgeError("Expected detections/<platform>/<slug>/rule.yml and query.kql pairs")
    rules, errors, seen, destinations = [], [], set(), set()
    for path in paths:
        try:
            rule = validate_rule(path)
            if rule.id in seen:
                raise ForgeError("Duplicate detection UUID")
            seen.add(rule.id)
            if rule.origin:
                key = (rule.origin["target_fingerprint"], rule.remote_id)
                if key in destinations:
                    raise ForgeError("Duplicate imported remote ID for the same target")
                destinations.add(key)
            rules.append(rule)
        except ForgeError as exc:
            errors.append(f"{path.relative_to(root)}: {exc}")
    if errors:
        raise ForgeError("\n".join(errors))
    return rules


def payload(rule: Rule) -> dict:
    d = rule.manifest
    description = f"{d['description']}\n{rule.marker}"
    if rule.platform == "sentinel":
        entities = []
        for e in d["entities"]:
            kind, identifier = SENTINEL_ENTITY[e["type"]]
            entities.append({"entityType": kind,
                             "fieldMappings": [{"identifier": identifier, "columnName": e["column"]}]})
        tactics = [a["tactic"] for a in d["attack"]]
        techniques = list(dict.fromkeys(t for a in d["attack"] for t in a["techniques"]))
        return {"kind": "Scheduled", "properties": {
            "displayName": d["name"], "description": description + "\nTriage: " + d["response"],
            "severity": d["severity"].capitalize(), "enabled": rule.enabled,
            "query": rule.query, "queryFrequency": duration(d["frequency_minutes"]),
            "queryPeriod": duration(d["lookback_minutes"]), "triggerOperator": "GreaterThan",
            "triggerThreshold": d["threshold"], "suppressionEnabled": False,
            "suppressionDuration": "PT1H", "entityMappings": entities,
            "tactics": tactics, "techniques": techniques,
            "incidentConfiguration": {"createIncident": True},
            "eventGroupingSettings": {"aggregationKind": "SingleAlert"},
        }}
    mappings = {}
    for e in d["entities"]:
        kind, column_key = XDR_ENTITY[e["type"]]
        mappings[kind] = [{column_key: e["column"]}]
    tactics = [{"tactic": a["tactic"], "techniques": [{"technique": t} for t in a["techniques"]]}
               for a in d["attack"]]
    return {
        "id": rule.remote_id, "displayName": d["name"], "description": description,
        "status": "enabled" if rule.enabled else "disabled",
        "queryCondition": {"queryText": rule.query},
        "schedule": {"frequency": duration(d["frequency_minutes"])},
        "detectionAction": {"alertTemplate": {
            "title": d.get("alert_title", d["name"]), "description": d.get("alert_description", d["description"]),
            "severity": d["severity"], "recommendedActions": d["response"],
            "entityMappings": mappings, "tactics": tactics,
        }},
    }


def new_rule(root: Path, platform: str, slug: str, title: str | None = None,
             query_source: Path | None = None) -> Path:
    if platform not in PLATFORMS or not SLUG.fullmatch(slug):
        raise ForgeError("Use sentinel or xdr and a lower-case hyphenated slug (2–64 characters)")
    folder = root / "detections" / platform / slug
    if folder.exists() or folder.is_symlink():
        raise ForgeError(f"Rule already exists: {folder}")
    supplied_query = None
    if query_source is not None:
        try:
            supplied_query = query_source.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ForgeError("Unable to read the supplied KQL file") from exc
        if not supplied_query.strip() or len(supplied_query) > 32768:
            raise ForgeError("Supplied KQL must be non-empty and at most 32768 characters")
    if title is not None:
        string(title, "title", 150)
    folder.mkdir(parents=True)
    data = {
        "id": str(uuid.uuid4()), "platform": platform,
        "name": title or slug.replace("-", " ").title(),
        "description": "Starter rule; review detection logic and tune for your environment.",
        "severity": "medium", "enabled": False, "frequency_minutes": 60,
        "attack": [], "response": "Review the underlying event and confirm expected activity.",
    }
    if platform == "sentinel":
        data.update(lookback_minutes=60, threshold=0, entities=[{"type":"ip", "column":"IPAddress"}])
        query = """// Replace this example with your KQL. Keep TimeGenerated and mapped columns.
SigninLogs
| where ResultType in ("50126", "50064")
| where isnotempty(IPAddress)
| summarize FailedAttempts=count(), LastSeen=max(TimeGenerated) by IPAddress
| where FailedAttempts >= 10
| project TimeGenerated=LastSeen, IPAddress, FailedAttempts
"""
    else:
        data.update(entities=[{"type":"device", "column":"DeviceId"}])
        query = """// Replace this example with your advanced hunting KQL.
DeviceProcessEvents
| where FileName =~ "mshta.exe"
| where ProcessCommandLine contains "https://" or ProcessCommandLine contains "http://"
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessCommandLine
"""
    (folder / "rule.yml").write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    (folder / "query.kql").write_text(supplied_query if supplied_query is not None else query, encoding="utf-8")
    if supplied_query is None:
        # Editable fixture scaffolding matches the provided KQL example.
        ts = "2026-01-15T12:00:00Z"
        if platform == "sentinel":
            columns = {"TimeGenerated": "datetime", "ResultType": "string", "IPAddress": "string"}
            row = {"TimeGenerated": ts, "ResultType": "50126", "IPAddress": "192.0.2.10"}
            positive, negative, table = [row.copy() for _ in range(10)], [row.copy() for _ in range(9)], "SigninLogs"
        else:
            columns = {"Timestamp": "datetime", "ReportId": "long", "DeviceId": "string",
                       "DeviceName": "string", "FileName": "string", "ProcessCommandLine": "string"}
            row = {"Timestamp": ts, "ReportId": 1, "DeviceId": "lab-device", "DeviceName": "lab-host",
                   "FileName": "mshta.exe", "ProcessCommandLine": "mshta.exe https://example.invalid/page"}
            positive = [row]
            negative = [{**row, "ProcessCommandLine": "mshta.exe local.hta"}]
            table = "DeviceProcessEvents"
        fixtures = {"table": table, "columns": columns,
                    "cases": [{"name": "positive example", "expected": 1, "rows": positive},
                              {"name": "negative example", "expected": 0, "rows": negative}]}
        (folder / "cases.yml").write_text(yaml.safe_dump(fixtures, sort_keys=False), encoding="utf-8")
    return folder


def init(root: Path) -> None:
    path = root / "forge.yml"
    if path.exists() or path.is_symlink() or (root / "detections").exists():
        raise ForgeError("Already initialized: refusing to overwrite forge.yml or detections/")
    root.mkdir(parents=True, exist_ok=True)
    config = {"targets": {
        "sentinel-lab": {"platform": "sentinel", "tenant_id": str(uuid.UUID(int=0)),
                         "subscription_id": str(uuid.UUID(int=0)), "resource_group": "replace-me",
                         "workspace": "replace-me", "workspace_id": str(uuid.UUID(int=0))},
        "xdr-lab": {"platform": "xdr", "tenant_id": str(uuid.UUID(int=0))},
    }}
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    new_rule(root, "sentinel", "failed-sign-ins")
    new_rule(root, "xdr", "mshta-remote-content")


def read_config(root: Path) -> dict:
    """Merge private target profiles over the portable project defaults."""
    base = read_yaml(root / "forge.yml")
    require_keys(base, {"targets"})
    if not isinstance(base["targets"], dict):
        raise ForgeError("Targets must be a mapping")
    profiles = dict(base["targets"])
    local = root / "forge.local.yml"
    if local.is_symlink():
        raise ForgeError("Symlinked local configuration is not supported")
    if local.exists():
        data = read_yaml(local)
        require_keys(data, {"targets"})
        if not isinstance(data["targets"], dict):
            raise ForgeError("Local targets must be a mapping")
        profiles.update(data["targets"])
    return {"targets": profiles}


def target_config(root: Path, target: str, online=False) -> dict:
    config = read_config(root)
    if target not in config["targets"]:
        raise ForgeError(f"Unknown target {target!r}; run forge setup or edit forge.yml")
    return validate_target(config["targets"][target], target, online)


def validate_target(d: dict, target: str, online=False) -> dict:
    if not isinstance(d, dict) or d.get("platform") not in PLATFORMS:
        raise ForgeError("Target platform must be sentinel or xdr")
    required = {"platform", "tenant_id"}
    optional = set()
    if d["platform"] == "sentinel":
        required.update(("subscription_id", "resource_group", "workspace"))
        optional.add("workspace_id")
    require_keys(d, required, optional)
    for key in ("tenant_id", "subscription_id", "workspace_id"):
        if key in d:
            guid(d[key], key)
            if online and uuid.UUID(d[key]).int == 0:
                raise ForgeError(f"Replace placeholder {key} for {target}")
    for key in ("resource_group", "workspace"):
        if key in d:
            if not isinstance(d[key], str) or not re.fullmatch(r"[A-Za-z0-9_.()-]{1,90}", d[key]):
                raise ForgeError(f"Invalid {key}")
            if d[key] in (".", ".."):
                raise ForgeError(f"Invalid {key}")
            if online and d[key] == "replace-me":
                raise ForgeError(f"Replace placeholder {key} for {target}")
    return d
