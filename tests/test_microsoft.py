"""Offline contract tests; fake Microsoft API transport never contacts a tenant."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

import yaml

from detectionforge.cloud import ARM, GRAPH, LOGS, Client, GRAPH_RULES, rule_url
from detectionforge.microsoft import ForgeError, init, load_rules, new_rule, payload, target_config
from detectionforge.microsoft_cli import main


class FakeCloud:
    def __init__(self, target, rules):
        self.target = target
        self.rules = rules
        self.remote = {}
        self.calls = []
        self.missing_schema = False
        self.partial = False
        self.mutate_on_second_read = False
        self.reads = 0

    def __call__(self, method, url, token, body=None, **kwargs):
        self.calls.append((method, url, deepcopy(body), kwargs))
        if url.startswith(LOGS):
            cols = ["TimeGenerated", "IPAddress"]
            return {"tables": [{"name": "PrimaryResult", "columns":
                                [{"name": col} for col in ([] if self.missing_schema else cols)],
                                "rows": []}], **({"error": {"code": "PartialError"}} if self.partial else {})}
        if "runHuntingQuery" in url:
            cols = ["Timestamp", "ReportId", "DeviceId"]
            return {"schema": [{"name": col} for col in ([] if self.missing_schema else cols)],
                    "results": [{"sensitive": "must not be printed"}]}
        if "workspaces/" in url and "/alertRules/" not in url:
            return {"properties": {"customerId": self.target["workspace_id"]}}
        if method == "GET":
            self.reads += 1
            if self.mutate_on_second_read and self.reads == 2:
                self.remote[url] = {"unexpected": True}
            return deepcopy(self.remote.get(url))
        if method == "POST":
            assert url == GRAPH_RULES
            self.remote[GRAPH_RULES + "/" + body["id"]] = deepcopy(body)
            return deepcopy(body)
        if method == "PATCH":
            self.remote[url].update(deepcopy(body))
            return deepcopy(self.remote[url])
        if method == "PUT":
            self.remote[url] = deepcopy(body)
            self.remote[url]["etag"] = "etag-test"
            return deepcopy(self.remote[url])
        raise AssertionError(method)

    def writes(self):
        return [call for call in self.calls if call[0] in ("PUT", "PATCH") or call[:2] == ("POST", GRAPH_RULES)]


class ForgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        init(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def rule(self, platform):
        return next(r for r in load_rules(self.root) if r.platform == platform)

    def change(self, platform, **updates):
        path = self.rule(platform).path
        data = yaml.safe_load(path.read_text())
        data.update(updates)
        path.write_text(yaml.safe_dump(data))
        return path

    def client(self, platform):
        t = target_config(self.root, f"{platform}-lab")
        t["tenant_id"] = "12345678-1234-4321-1234-123456789012"
        if platform == "sentinel":
            t["workspace_id"] = "12345678-1234-4321-1234-123456789012"
        rules = [self.rule(platform)]
        fake = FakeCloud(t, rules)
        return Client(t, token_provider=lambda *_: "fake-token", transport=fake), fake, rules

    def apply(self, client, changes, allow=False):
        return client.apply(changes, allow_enable=allow, backup_dir=self.root / "backup")

    def test_init_and_no_overwrite(self):
        self.assertEqual(len(load_rules(self.root)), 2)
        with self.assertRaises(ForgeError):
            init(self.root)
        with self.assertRaises(ForgeError):
            new_rule(self.root, "sentinel", "failed-sign-ins")

    def test_new(self):
        new_rule(self.root, "xdr", "interpreter")
        self.assertEqual(len(load_rules(self.root)), 3)

    def test_existing_query_scaffold(self):
        src = self.root / "existing.kql"
        src.write_text("DeviceProcessEvents | project Timestamp, ReportId, DeviceId")
        folder = new_rule(self.root, "xdr", "existing", query_source=src)
        self.assertEqual((folder / "query.kql").read_text(), src.read_text())
        self.assertFalse(yaml.safe_load((folder / "rule.yml").read_text())["enabled"])
        self.assertEqual(len(load_rules(self.root)), 3)

    def test_unknown_metadata(self):
        self.change("sentinel", typo=True)
        with self.assertRaisesRegex(ForgeError, "unknown keys: typo"):
            load_rules(self.root)

    def test_duplicate_yaml(self):
        path = self.rule("sentinel").path
        path.write_text(path.read_text() + "enabled: true\n")
        with self.assertRaisesRegex(ForgeError, "Duplicate YAML key"):
            load_rules(self.root)

    def test_duplicate_id(self):
        self.change("xdr", id=self.rule("sentinel").id)
        with self.assertRaisesRegex(ForgeError, "Duplicate detection UUID"):
            load_rules(self.root)

    def test_invalid_boolean(self):
        self.change("xdr", enabled="true")
        with self.assertRaisesRegex(ForgeError, "enabled must"):
            load_rules(self.root)

    def test_bad_sentinel_schedule(self):
        self.change("sentinel", lookback_minutes=5)
        with self.assertRaisesRegex(ForgeError, "lookback_minutes"):
            load_rules(self.root)

    def test_bad_xdr_schedule(self):
        self.change("xdr", frequency_minutes=5)
        with self.assertRaisesRegex(ForgeError, "XDR supports"):
            load_rules(self.root)

    def test_required_kql_columns(self):
        self.rule("xdr").path.with_name("query.kql").write_text("DeviceProcessEvents | count")
        with self.assertRaisesRegex(ForgeError, "ReportId"):
            load_rules(self.root)

    def test_comment_does_not_satisfy_column_lint(self):
        self.rule("xdr").path.with_name("query.kql").write_text(
            "DeviceProcessEvents | count\n// Timestamp ReportId DeviceId")
        with self.assertRaisesRegex(ForgeError, "Timestamp"):
            load_rules(self.root)

    def test_management_commands_rejected(self):
        self.rule("sentinel").path.with_name("query.kql").write_text(
            ".show tables\n// TimeGenerated IPAddress")
        with self.assertRaisesRegex(ForgeError, "management commands"):
            load_rules(self.root)

    def test_orphan_query(self):
        folder = self.root / "detections" / "sentinel" / "orphan"
        folder.mkdir()
        (folder / "query.kql").write_text("Heartbeat")
        with self.assertRaisesRegex(ForgeError, "pairs"):
            load_rules(self.root)

    def test_sentinel_payload(self):
        r = self.rule("sentinel")
        p = payload(r)
        self.assertEqual(p["kind"], "Scheduled")
        self.assertEqual(p["properties"]["queryFrequency"], "PT1H")
        self.assertFalse(p["properties"]["enabled"])
        self.assertIn(r.marker, p["properties"]["description"])
        self.assertEqual(p["properties"]["entityMappings"][0]["entityType"], "IP")

    def test_xdr_payload(self):
        r = self.rule("xdr")
        p = payload(r)
        self.assertEqual(p["id"], r.id)
        self.assertEqual(p["status"], "disabled")
        self.assertEqual(p["queryCondition"]["queryText"], r.query)
        self.assertNotIn("automatedActions", p["detectionAction"])
        self.assertEqual(p["detectionAction"]["alertTemplate"]["entityMappings"],
                         {"hosts": [{"deviceIdColumn": "DeviceId"}]})

    def test_placeholder_target_rejected_online(self):
        with self.assertRaisesRegex(ForgeError, "Replace placeholder"):
            target_config(self.root, "sentinel-lab", online=True)

    def test_cli_offline_compile_json(self):
        output = StringIO()
        with redirect_stdout(output):
            rc = main(["--root", str(self.root), "deploy", "--target", "xdr-lab", "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["changes"][0]["action"], "compile")

    def test_apply_requires_explicit_target_confirmation(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(main(["--root", str(self.root), "deploy", "--target", "xdr-lab", "--apply"]), 1)

    def test_plan_never_writes(self):
        client, fake, rules = self.client("sentinel")
        self.assertEqual(client.plan(rules)[0].action, "create")
        self.assertFalse(fake.writes())

    def test_sentinel_create_then_noop(self):
        client, fake, rules = self.client("sentinel")
        self.assertEqual(len(self.apply(client, client.plan(rules))), 1)
        self.assertEqual(fake.writes()[0][0], "PUT")
        self.assertEqual(fake.writes()[0][3]["headers"]["If-None-Match"], "*")
        self.assertEqual(client.plan(rules)[0].action, "unchanged")
        self.assertEqual(len(self.apply(client, client.plan(rules))), 0)

    def test_xdr_create_then_patch(self):
        client, fake, rules = self.client("xdr")
        self.apply(client, client.plan(rules))
        self.assertEqual(fake.writes()[0][:2], ("POST", GRAPH_RULES))
        self.change("xdr", severity="high")
        changed = client.plan([self.rule("xdr")])
        self.assertEqual(changed[0].action, "update")
        self.apply(client, changed)
        self.assertEqual(fake.writes()[1][0], "PATCH")
        self.assertNotIn("id", fake.writes()[1][2])

    def test_sentinel_update_etag_and_backup(self):
        client, fake, rules = self.client("sentinel")
        self.apply(client, client.plan(rules))
        self.change("sentinel", severity="high")
        self.apply(client, client.plan([self.rule("sentinel")]))
        write = fake.writes()[-1]
        self.assertEqual(write[2]["etag"], "etag-test")
        self.assertEqual(write[3]["headers"]["If-Match"], "etag-test")
        snapshots = list((self.root / "backup").glob("*/*.json"))
        self.assertEqual(len(snapshots), 2)

    def test_existing_unmanaged_rule_refused(self):
        client, fake, rules = self.client("xdr")
        p = payload(rules[0])
        p["description"] = "Unrelated"
        fake.remote[rule_url(fake.target, rules[0])] = p
        with self.assertRaisesRegex(ForgeError, "unmanaged"):
            client.plan(rules)
        self.assertFalse(fake.writes())

    def test_response_actions_refused(self):
        client, fake, rules = self.client("xdr")
        p = payload(rules[0])
        p["detectionAction"]["automatedActions"] = {"isolateDevices": [{"deviceIdColumn":"DeviceId"}]}
        fake.remote[rule_url(fake.target, rules[0])] = p
        with self.assertRaisesRegex(ForgeError, "response actions"):
            client.plan(rules)
        self.assertFalse(fake.writes())

    def test_live_schema_failure_blocks_writes(self):
        client, fake, rules = self.client("xdr")
        fake.missing_schema = True
        with self.assertRaisesRegex(ForgeError, "missing"):
            self.apply(client, client.plan(rules))
        self.assertFalse(fake.writes())

    def test_partial_log_results_block_writes(self):
        client, fake, rules = self.client("sentinel")
        fake.partial = True
        with self.assertRaisesRegex(ForgeError, "partial"):
            self.apply(client, client.plan(rules))
        self.assertFalse(fake.writes())

    def test_enabled_gate(self):
        self.change("xdr", enabled=True)
        client, fake, rules = self.client("xdr")
        with self.assertRaisesRegex(ForgeError, "allow-enable"):
            self.apply(client, client.plan(rules))
        self.assertFalse(fake.writes())
        self.apply(client, client.plan(rules), allow=True)
        self.assertEqual(fake.writes()[0][2]["status"], "enabled")

    def test_drift_between_plan_and_apply_stops_write(self):
        client, fake, rules = self.client("xdr")
        fake.mutate_on_second_read = True
        with self.assertRaisesRegex(ForgeError, "remote state changed"):
            self.apply(client, client.plan(rules))
        self.assertFalse(fake.writes())


if __name__ == "__main__":
    unittest.main()
