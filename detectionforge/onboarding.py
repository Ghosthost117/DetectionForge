"""Read-only snapshots and deliberately conservative conversion of existing Microsoft rules.

Only the field subset DetectionForge can round-trip is eligible for adoption.
Everything else is retained as exact API JSON for review, never silently flattened.
"""
from __future__ import annotations

from copy import deepcopy
from collections import Counter
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import uuid

import yaml

from .microsoft import (ForgeError, REMOTE_ID, SENTINEL_ENTITY, XDR_ENTITY,
                        Rule, payload, target_fingerprint, validate_rule)


def remote_id(raw, platform):
    value = raw.get("name") if platform == "sentinel" else raw.get("id")
    if not isinstance(value, str) or not REMOTE_ID.fullmatch(value):
        raise ForgeError("Missing or unsupported native rule ID")
    return value


def tidy(value):
    """Ignore annotation/null/empty defaults, not meaningful extra settings."""
    if isinstance(value, dict):
        return {k: cleaned for k, v in value.items()
                if not k.startswith("@") and (cleaned := tidy(v)) not in (None, "", [], {})}
    if isinstance(value, list):
        return [tidy(v) for v in value]
    return value


def minutes(value):
    if not isinstance(value, str):
        raise ForgeError("Unsupported schedule")
    # ISO 8601 day/hour/minute only, no fractions or seconds.
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", value)
    if not m or not any(m.groups()):
        raise ForgeError("Unsupported schedule")
    d, h, n = (int(x or 0) for x in m.groups())
    return d * 1440 + h * 60 + n


def source_digest(raw, platform):
    if platform == "sentinel":
        stable = deepcopy(raw.get("properties", {}))
        stable.pop("lastModifiedUtc", None)
    else:
        # Rule service-generated timestamps/status metadata are not configuration.
        stable = {k: deepcopy(raw.get(k)) for k in (
            "id", "displayName", "description", "status", "queryCondition", "schedule",
            "detectionAction", "isEnabled", "scope", "scopes", "deviceGroupIds")}
        if isinstance(stable["schedule"], dict):
            stable["schedule"].pop("nextRunDateTime", None)
            stable["schedule"].pop("lastRunDateTime", None)
    return hashlib.sha256(json.dumps(tidy(stable), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def slugify(name, local_id):
    slug = re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")
    if not slug or not slug[0].isalpha():
        slug = "rule-" + slug
    return slug[:44].rstrip("-") + "-" + local_id[:8]


def sentinel_entities(rows):
    result = []
    if not isinstance(rows, list):
        raise ForgeError("Missing entity mapping")
    for row in rows:
        fields = row.get("fieldMappings", [])
        if len(fields) != 1:
            raise ForgeError("Complex Sentinel entity mapping")
        field = fields[0]
        match = next((k for k, v in SENTINEL_ENTITY.items()
                      if v == (row.get("entityType"), field.get("identifier"))), None)
        if not match:
            raise ForgeError("Unsupported Sentinel entity mapping")
        result.append({"type": match, "column": field["columnName"]})
    return result


def graph_entities(rows):
    result = []
    if not isinstance(rows, dict):
        raise ForgeError("Missing XDR entity mapping")
    for name, values in rows.items():
        if not values or name.startswith("@"):
            continue
        for item in values:
            match = next((k for k, (group, col) in XDR_ENTITY.items()
                          if group == name and col in item and set(tidy(item)) == {col}), None)
            if not match:
                raise ForgeError("Unsupported XDR entity mapping")
            result.append({"type": match, "column": item[XDR_ENTITY[match][1]]})
    return result


def assert_equal(actual, expected, ignore=()):
    """Both directions: an unfamiliar non-empty setting must not disappear."""
    a, b = deepcopy(actual), deepcopy(expected)
    for key in ignore:
        a.pop(key, None)
        b.pop(key, None)
    a, b = tidy(a), tidy(b)
    if a != b:
        keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        raise ForgeError("Unsupported or non-round-tripping settings: " + ", ".join(keys))


def convertible(raw: dict, target: dict):
    """Return (manifest, KQL, slug); raise for any unsupported native configuration."""
    platform = target["platform"]
    rid = remote_id(raw, platform)
    fingerprint = target_fingerprint(target)
    try:
        local_id = str(uuid.UUID(rid))
        if local_id != rid:
            raise ValueError()
    except ValueError:
        local_id = str(uuid.uuid5(uuid.NAMESPACE_URL, fingerprint + "/" + rid))
    origin = {"remote_id": rid, "target_fingerprint": fingerprint,
              "source_digest": source_digest(raw, platform)}
    if platform == "sentinel":
        if raw.get("kind") != "Scheduled":
            raise ForgeError("Only Scheduled Sentinel rules are portable")
        p = deepcopy(raw["properties"])
        desc = p["description"]
        if not isinstance(desc, str) or "[DetectionForge:" in desc:
            raise ForgeError("Already managed or invalid ownership metadata")
        tactics, techniques = p.get("tactics") or [], p.get("techniques") or []
        if (bool(tactics) != bool(techniques)) or len(tactics) > 1:
            raise ForgeError("Sentinel tactic/technique mapping cannot be reconstructed unambiguously")
        attack = [{"tactic": tactics[0], "techniques": techniques}] if tactics else []
        d = {"id": local_id, "platform": platform, "name": p["displayName"],
             "description": desc, "severity": p["severity"].lower(), "enabled": p["enabled"],
             "frequency_minutes": minutes(p["queryFrequency"]),
             "lookback_minutes": minutes(p["queryPeriod"]), "threshold": p["triggerThreshold"],
             "entities": sentinel_entities(p["entityMappings"]), "attack": attack,
             "response": "Review the source analytics rule and its investigation guidance.",
             "origin": origin}
        query = p["query"].strip()
        # Permit a disabled nested default grouping object but preserve any active/custom settings.
        group = p.get("incidentConfiguration", {}).get("groupingConfiguration")
        if group is not None and set(tidy(group)) <= {"enabled"} and group.get("enabled") is False:
            p["incidentConfiguration"].pop("groupingConfiguration", None)
        expected = payload(Rule(Path("rule.yml"), d, query))["properties"]
        # Time representations and trailing whitespace may differ, not semantics.
        from .microsoft import duration
        p["queryFrequency"] = duration(d["frequency_minutes"])
        p["queryPeriod"] = duration(d["lookback_minutes"])
        p["query"] = query
        # Only these exact metadata fields differ; no query or behavior settings are dropped.
        assert_equal(p, expected, ("description", "lastModifiedUtc"))
    else:
        meta = raw["detectionAction"]
        if not isinstance(meta, dict) or tidy(meta.get("automatedActions")) not in (None, [], {}):
            raise ForgeError("Existing response automation; export only")
        desc = raw["description"]
        if not isinstance(desc, str) or "[DetectionForge:" in desc:
            raise ForgeError("Already managed or invalid ownership metadata")
        alert = meta["alertTemplate"]
        status = raw["status"]
        if status not in ("enabled", "disabled"):
            raise ForgeError("Nonstandard or auto-disabled XDR rule; export only")
        attack = [{"tactic": a["tactic"], "techniques": [t["technique"] for t in a["techniques"]]}
                  for a in (alert.get("tactics") or [])]
        d = {"id": local_id, "platform": platform, "name": raw["displayName"], "description": desc,
             "alert_title": alert["title"], "alert_description": alert["description"],
             "severity": alert["severity"].lower(), "enabled": status == "enabled",
             "frequency_minutes": minutes(raw["schedule"]["frequency"]),
             "entities": graph_entities(alert["entityMappings"]), "attack": attack,
             "response": alert["recommendedActions"], "origin": origin}
        query = raw["queryCondition"]["queryText"].strip()
        expected = payload(Rule(Path("rule.yml"), d, query))
        # Compare the complete known writable projection. Reject unknown populated fields
        # rather than assuming they are harmless; service-generated metadata is explicit.
        actual = deepcopy(raw)
        for key in ("createdBy", "createdDateTime", "lastModifiedBy", "lastModifiedDateTime",
                    "lastRunDetails", "lastRunDateTime", "nextRunDateTime", "runStatus"):
            actual.pop(key, None)
        actual["schedule"].pop("nextRunDateTime", None)
        actual["schedule"].pop("lastRunDateTime", None)
        from .microsoft import duration
        actual["schedule"]["frequency"] = duration(d["frequency_minutes"])
        actual["queryCondition"]["queryText"] = query
        assert_equal(actual, expected, ("description",))
    return d, query, slugify(d["name"], local_id)


def evaluate(raw, target):
    try:
        return convertible(raw, target)
    except (KeyError, TypeError, AttributeError, IndexError, ValueError) as exc:
        raise ForgeError("Missing or unsupported native fields") from exc


def response_items(path: Path):
    """Read an explicitly supplied API response (list or {value: [...]}); no network."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError) as exc:
        raise ForgeError("Could not read rule export JSON") from exc
    if isinstance(data, dict):
        if data.get("nextLink") or data.get("@odata.nextLink"):
            raise ForgeError("Export has an unresolved next page; collect all rules first")
        data = data.get("value")
    if not isinstance(data, list) or any(not isinstance(r, dict) for r in data):
        raise ForgeError("Expected a rule list or an API value array")
    return data


def export_rules(root: Path, target: dict, rules: list[dict], output: Path | None = None):
    """Always private, no overwrite; exact raw data retained even if unconvertible."""
    if output:
        folder = output.resolve()
        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    else:
        base = root / "forge-out" / "imports"
        base.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix=target["platform"] + "-", dir=base))
    raw_folder = folder / "raw"
    raw_folder.mkdir(mode=0o700)
    candidates = folder / "candidates" / target["platform"]
    candidates.mkdir(parents=True, mode=0o700)
    entries = []
    ids = Counter()
    for item in rules:
        try:
            ids[remote_id(item, target["platform"])] += 1
        except ForgeError:
            pass
    for i, raw in enumerate(rules, 1):
        raw_path = raw_folder / f"{i:05d}.json"
        with open(raw_path, "x", encoding="utf-8") as fp:
            json.dump(raw, fp, indent=2, ensure_ascii=False)
        os.chmod(raw_path, 0o600)
        entry = {"snapshot": str(raw_path.relative_to(folder))}
        path, created = None, False
        try:
            rid = remote_id(raw, target["platform"])
            entry["remote_id"] = rid
            if ids[rid] != 1:
                raise ForgeError("Duplicate remote ID in export")
            props = raw.get("properties", {}) if target["platform"] == "sentinel" else raw
            entry["name"] = str(props.get("displayName") or rid)
            if "[DetectionForge:" in str(props.get("description")):
                entry.update(status="already-managed", reason="Ownership marker present")
            else:
                d, query, slug = evaluate(raw, target)
                path = candidates / slug
                path.mkdir(mode=0o700)
                created = True
                (path / "rule.yml").write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
                (path / "query.kql").write_text(query + "\n", encoding="utf-8")
                validate_rule(path / "rule.yml")
                entry.update(status="candidate", candidate=str(path.relative_to(folder)))
        except (ForgeError, OSError) as exc:
            if created and path is not None and path.exists():
                shutil.rmtree(path)
            entry.update(status="review", reason=str(exc))
        entries.append(entry)
    report = {"platform": target["platform"], "target_fingerprint": target_fingerprint(target),
              "total": len(entries), "entries": entries}
    (folder / "inventory.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    def cell(value):
        return html.escape(str(value)).replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    lines = ["# DetectionForge import inventory", "", f"Platform: {target['platform']} · Total: {len(entries)}",
             "", "| Native ID | Name | Status | Candidate / review reason |",
             "| --- | --- | --- | --- |"]
    for row in entries:
        lines.append("| " + " | ".join(cell(v) for v in (row.get("remote_id", "Unknown"),
                      row.get("name", ""), row["status"], row.get("candidate", row.get("reason", "")))) + " |")
    (folder / "inventory.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder, report


def stage_candidates(root: Path, target: dict, source: Path, selection: str | None = None):
    """Copy validated candidates into deployable source tree without contacting Microsoft."""
    from .microsoft import load_rules
    candidates = source.resolve() / "candidates" / target["platform"]
    paths = sorted(candidates.glob("*/rule.yml"))
    if selection:
        paths = [p for p in paths if p.parent.name == selection]
    if not paths:
        raise ForgeError("No matching import candidates")
    existing = load_rules(root) if (root / "detections").exists() and list((root / "detections").glob("*/*/rule.yml")) else []
    ids = {r.id for r in existing}
    prepared = []
    for p in paths:
        r = validate_rule(p)
        if not r.origin or r.origin["target_fingerprint"] != target_fingerprint(target):
            raise ForgeError("Candidate belongs to a different target")
        dest = root / "detections" / r.platform / r.slug
        if dest.exists() or r.id in ids:
            raise ForgeError(f"Candidate collision: {r.slug}; no candidates staged")
        ids.add(r.id)
        prepared.append((p.parent, dest))
    for src, dest in prepared:
        dest.mkdir(parents=True, exist_ok=False)
        for file in ("rule.yml", "query.kql"):
            shutil.copyfile(src / file, dest / file)
    return [str(dest.relative_to(root)) for _, dest in prepared]
