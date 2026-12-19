"""Cloud adapters for global Azure and Microsoft Graph; writes are explicitly gated."""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, unquote
from urllib.request import Request, build_opener, HTTPRedirectHandler

from .microsoft import ForgeError, Rule, payload, duration, target_fingerprint
from .onboarding import evaluate

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
LOGS = "https://api.loganalytics.azure.com"
SENTINEL_API = "2025-09-01"
GRAPH_RULES = GRAPH + "/v1.0/security/rules/detectionRules"


def get_token(resource: str, tenant: str) -> str:
    # User-supplied tokens are optional; az login also works with OIDC service principals.
    key = {ARM: "FORGE_ARM_TOKEN", GRAPH: "FORGE_GRAPH_TOKEN", LOGS: "FORGE_LOGS_TOKEN"}[resource]
    token = os.environ.get(key)
    if not token:
        try:
            result = subprocess.run(
                ["az", "account", "get-access-token", "--resource", resource,
                 "--tenant", tenant, "--query", "accessToken", "-o", "tsv"],
                capture_output=True, text=True, check=True, timeout=60,
            )
            token = result.stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise ForgeError(f"Could not obtain a token for {resource}. Authenticate with Azure CLI "
                             f"or supply {key} through your secret manager.") from exc
    # This is only an accidental cross-tenant guard, not signature validation.
    # The Microsoft API authenticates/authorizes the bearer token itself.
    try:
        segment = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        if claims["tid"].lower() != tenant:
            raise ValueError
    except (IndexError, KeyError, ValueError, TypeError, AttributeError) as exc:
        raise ForgeError(f"Token for {resource} does not identify the configured tenant") from exc
    return token


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(method, url, token, body=None, *, allow_missing=False, headers=None):
    if not any(url.startswith(base + "/") for base in (ARM, GRAPH, LOGS)):
        raise ForgeError("Unsupported Microsoft endpoint")
    req = Request(url, method=method, data=None if body is None else json.dumps(body).encode(),
                  headers={"Authorization": "Bearer " + token,
                           "Content-Type": "application/json; charset=utf-8",
                           "Accept": "application/json", **(headers or {})})
    try:
        with build_opener(NoRedirect()).open(req, timeout=65) as response:
            raw = response.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ForgeError("Microsoft API response exceeded 16 MiB")
            result = json.loads(raw) if raw else {}
            if not isinstance(result, dict):
                raise ForgeError("Unexpected Microsoft API response")
            return result
    except HTTPError as exc:
        if allow_missing and exc.code == 404:
            return None
        # Do not echo cloud bodies, tokens, or log records.
        raise ForgeError(f"Microsoft API returned HTTP {exc.code} for {method}. "
                         "Check configuration, permissions and service logs. "
                         "For a write, inspect remote state before retrying.") from exc
    except (URLError, TimeoutError, ValueError) as exc:
        raise ForgeError(f"Microsoft API {method} did not complete cleanly. "
                         "Inspect remote state before retrying a write.") from exc


def arm_workspace(target):
    parts = [target["subscription_id"], target["resource_group"], target["workspace"]]
    sub, rg, ws = (quote(x, safe="") for x in parts)
    return (f"{ARM}/subscriptions/{sub}/resourceGroups/{rg}/providers/"
            f"Microsoft.OperationalInsights/workspaces/{ws}")


def rule_url(target, rule: Rule) -> str:
    if rule.platform == "sentinel":
        return (arm_workspace(target) + f"/providers/Microsoft.SecurityInsights/alertRules/"
                f"{quote(rule.remote_id, safe='')}?api-version={SENTINEL_API}")
    return f"{GRAPH_RULES}/{quote(rule.remote_id, safe='')}"


def same(desired, current):
    """Compare managed fields, ignoring read-only/service-default object fields."""
    if isinstance(desired, dict):
        return isinstance(current, dict) and all(
            same(v, current.get(k)) for k, v in desired.items()
        )
    if isinstance(desired, list):
        if not desired and current is None:
            return True
        return (isinstance(current, list) and len(desired) == len(current)
                and all(same(a, b) for a, b in zip(desired, current)))
    return type(desired) is type(current) and desired == current


def changed_fields(desired: dict, current: dict) -> list[str]:
    if "properties" in desired:
        return [f"properties.{key}" for key, value in desired["properties"].items()
                if not same(value, current.get("properties", {}).get(key))]
    return [key for key, value in desired.items() if not same(value, current.get(key))]


def nonempty(value):
    if isinstance(value, dict):
        return any(nonempty(v) for k, v in value.items() if not k.startswith("@"))
    if isinstance(value, list):
        return any(nonempty(v) for v in value)
    return value not in (None, False, "", 0)


@dataclass
class Change:
    rule: Rule
    url: str
    action: str
    desired: dict
    current: dict | None
    changes: list[str]

    def summary(self):
        return {"id": self.rule.id, "remote_id": self.rule.remote_id, "rule": self.rule.slug, "platform": self.rule.platform,
                "action": self.action, "enabled": self.rule.enabled, "changed_fields": self.changes}


class Client:
    def __init__(self, target: dict, token_provider=get_token, transport=request):
        self.target = target
        self.token_provider = token_provider
        self.transport = transport
        self.tokens = {}

    def call(self, method, url, resource, body=None, **kwargs):
        if resource not in self.tokens:
            self.tokens[resource] = self.token_provider(resource, self.target["tenant_id"])
        return self.transport(method, url, self.tokens[resource], body, **kwargs)

    def verify_workspace(self):
        if self.target["platform"] != "sentinel":
            return
        # Detect typo/missing workspace separately from an absent alert rule.
        workspace = self.call("GET", arm_workspace(self.target) + "?api-version=2025-02-01", ARM)
        if self.target.get("workspace_id"):
            actual = workspace.get("properties", {}).get("customerId")
            if not isinstance(actual, str) or actual.lower() != self.target["workspace_id"]:
                raise ForgeError("Workspace ID does not match the target ARM workspace")

    def inventory(self, max_pages=1000):
        """Read all rule pages, rejecting redirects, cross-tenant paths and loops."""
        self.verify_workspace()
        if self.target["platform"] == "sentinel":
            base = arm_workspace(self.target) + "/providers/Microsoft.SecurityInsights/alertRules"
            url, resource, next_key = base + "?api-version=" + SENTINEL_API, ARM, "nextLink"
        else:
            base = url = GRAPH_RULES
            resource, next_key = GRAPH, "@odata.nextLink"
        expected = urlsplit(base)
        seen, items = set(), []
        for _ in range(max_pages):
            actual = urlsplit(url)
            if (actual.scheme != "https" or actual.netloc.lower() != expected.netloc.lower()
                or actual.fragment or unquote(actual.path).lower() != unquote(expected.path).lower()
                or url in seen):
                raise ForgeError("Unexpected or repeated inventory pagination link")
            seen.add(url)
            page = self.call("GET", url, resource)
            values = page.get("value")
            if not isinstance(values, list) or any(not isinstance(v, dict) for v in values):
                raise ForgeError("Invalid rule inventory response")
            items.extend(values)
            if len(items) > 50000:
                raise ForgeError("Inventory exceeds 50,000 rules")
            url = page.get(next_key)
            if not url:
                return items
            if not isinstance(url, str):
                raise ForgeError("Invalid inventory pagination link")
        raise ForgeError("Inventory page limit reached; no partial import")

    def plan(self, rules: list[Rule]) -> list[Change]:
        self.verify_workspace()
        changes = []
        for rule in rules:
            if rule.origin and rule.origin["target_fingerprint"] != target_fingerprint(self.target):
                raise ForgeError(f"{rule.slug}: imported rule is bound to another target")
            url = rule_url(self.target, rule)
            resource = ARM if rule.platform == "sentinel" else GRAPH
            desired = payload(rule)
            current = self.call("GET", url, resource, allow_missing=True)
            if current is None:
                if rule.origin:
                    raise ForgeError(f"{rule.slug}: imported remote rule no longer exists; refusing duplicate creation")
                changes.append(Change(rule, url, "create", desired, None, list(desired)))
                continue
            properties = current.get("properties", {}) if rule.platform == "sentinel" else current
            if rule.marker not in (properties.get("description") or "").splitlines():
                if not rule.origin:
                    raise ForgeError(f"{rule.slug}: matching ID belongs to an unmanaged rule. Refusing adoption.")
                try:
                    manifest, query, _ = evaluate(current, self.target)
                except ForgeError as exc:
                    raise ForgeError(f"{rule.slug}: remote rule no longer safely convertible: {exc}") from exc
                if manifest != rule.manifest or query != rule.query:
                    raise ForgeError(f"{rule.slug}: source or local candidate changed; re-import before adoption")
                changes.append(Change(rule, url, "adopt", desired, current, ["description / ownership marker"]))
                continue
            if rule.platform == "sentinel" and current.get("kind") != "Scheduled":
                raise ForgeError(f"{rule.slug}: existing Sentinel rule is not Scheduled")
            if rule.platform == "xdr" and nonempty(current.get("detectionAction", {}).get("automatedActions")):
                raise ForgeError(f"{rule.slug}: existing XDR rule has response actions; refusing update")
            diffs = changed_fields(desired, current)
            if diffs and rule.origin:
                # A portal edit might add settings outside the portable model.
                # Re-check representability before updating an adopted rule.
                unmarked = deepcopy(current)
                props = unmarked.get("properties", {}) if rule.platform == "sentinel" else unmarked
                props["description"] = "\n".join(line for line in props.get("description", "").splitlines()
                                                  if line != rule.marker)
                if rule.platform == "sentinel":
                    unmarked.setdefault("name", rule.remote_id)
                try:
                    evaluate(unmarked, self.target)
                except ForgeError as exc:
                    raise ForgeError(f"{rule.slug}: adopted rule has unsupported remote configuration; refusing update: {exc}") from exc
            changes.append(Change(rule, url, "update" if diffs else "unchanged",
                                  desired, current, diffs))
        return changes

    def smoke(self, rule: Rule) -> None:
        # Append a bounded result operation: no raw event records in output.
        # This does not bound scan costs, or measure detection effectiveness.
        query = rule.query.rstrip(";").rstrip() + "\n| take 1"
        if rule.platform == "sentinel":
            workspace_id = self.target.get("workspace_id")
            if not workspace_id or workspace_id == "00000000-0000-0000-0000-000000000000":
                raise ForgeError("Live Sentinel check requires workspace_id in forge.yml")
            result = self.call("POST", f"{LOGS}/v1/workspaces/{workspace_id}/query", LOGS,
                               {"query": query, "timespan": duration(rule.manifest["lookback_minutes"])},
                               headers={"Prefer": "wait=45"})
            if result.get("error"):
                raise ForgeError(f"{rule.slug}: Log Analytics reported partial or failed results")
            tables = [t for t in result.get("tables", []) if t.get("name") == "PrimaryResult"]
            if len(tables) != 1:
                raise ForgeError(f"{rule.slug}: expected exactly one PrimaryResult table")
            columns = {col.get("name") for col in tables[0].get("columns", [])}
        else:
            result = self.call("POST", GRAPH + "/v1.0/security/runHuntingQuery", GRAPH,
                               {"Query": query, "Timespan": duration(rule.manifest["frequency_minutes"])})
            if result.get("error"):
                raise ForgeError(f"{rule.slug}: XDR returned an error")
            columns = {col.get("name") for col in result.get("schema", [])}
        missing = rule.required_columns - columns
        if missing:
            raise ForgeError(f"{rule.slug}: live query output missing {', '.join(sorted(missing))}")

    def apply(self, changes: list[Change], *, allow_enable: bool, backup_dir: Path, allow_adopt: bool = False) -> list[dict]:
        pending = [c for c in changes if c.action != "unchanged"]
        if any(c.action == "adopt" for c in pending) and not allow_adopt:
            raise ForgeError("First-time adoption requires explicit --allow-adopt")
        if any(c.rule.enabled for c in pending) and not allow_enable:
            raise ForgeError("An enabled rule is in the change set; use --allow-enable after review")
        # Validate the whole change set before the first write.
        for c in pending:
            if c.action in ("update", "adopt") and c.rule.platform == "sentinel" and not c.current.get("etag"):
                raise ForgeError(f"{c.rule.slug}: Sentinel update missing ETag; stop and investigate")
            self.smoke(c.rule)
        if not pending:
            return []
        backup_dir.mkdir(parents=True, exist_ok=True)
        # Private local snapshots for manual recovery; no raw event data.
        folder = Path(tempfile.mkdtemp(prefix="pre-deploy-", dir=backup_dir))
        for c in pending:
            path = folder / f"{c.rule.id}.json"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"action": c.action, "previous": c.current}, stream, indent=2)
        receipts = []
        for c in pending:
            resource = ARM if c.rule.platform == "sentinel" else GRAPH
            # Recheck remote state before each change; no retries on errors.
            latest = self.call("GET", c.url, resource, allow_missing=True)
            if latest != c.current:
                raise ForgeError(f"{c.rule.slug}: remote state changed since plan. Re-run online plan. "
                                 f"{len(receipts)} preceding change(s) succeeded.")
            body = dict(c.desired)
            headers = {}
            if c.rule.platform == "sentinel":
                method, url = "PUT", c.url
                if c.current:
                    body["etag"] = c.current["etag"]
                    headers["If-Match"] = c.current["etag"]
                else:
                    headers["If-None-Match"] = "*"
            elif c.action == "create":
                method, url = "POST", GRAPH_RULES
            else:
                method, url = "PATCH", c.url
                body.pop("id")
                if c.action == "adopt":
                    # Preserve all behavior on the first write: only stamp metadata.
                    body = {"description": body["description"]}
            try:
                result = self.call(method, url, resource, body, headers=headers)
                # Confirm known resource identity and a matching managed projection.
                # A reported failure is not a rollback; inspect the portal.
                if not result or changed_fields(c.desired, result):
                    raise ForgeError("Microsoft returned an unexpected or normalized response; inspect remote state")
            except ForgeError as exc:
                raise ForgeError(f"{c.rule.slug}: {exc}; {len(receipts)} preceding change(s) returned success. "
                                 "No automatic rollback. Check the backup and online plan.") from exc
            receipts.append(c.summary())
        return receipts
