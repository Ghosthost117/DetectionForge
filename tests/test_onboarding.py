"""Import/adoption tests with local fixtures and injected HTTP transport."""
from copy import deepcopy
from pathlib import Path
import json
import tempfile
import unittest

import yaml

from detectionforge.cloud import Client, GRAPH_RULES, ARM, arm_workspace, SENTINEL_API, rule_url
from detectionforge.microsoft import ForgeError, init, target_config, load_rules, validate_rule
from detectionforge.onboarding import export_rules, stage_candidates, response_items, evaluate
from tests.test_microsoft import FakeCloud

DEMO = Path(__file__).resolve().parents[1] / "fixtures" / "import"


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        init(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def target(self, platform):
        t = target_config(self.root, platform + "-lab")
        t["tenant_id"] = "11111111-1111-4111-8111-111111111111"
        if platform == "sentinel":
            t.update(workspace_id="22222222-2222-4222-8222-222222222222",
                     subscription_id="33333333-3333-4333-8333-333333333333",
                     resource_group="lab-group", workspace="lab-workspace")
        return t

    def candidate(self, platform):
        target = self.target(platform)
        raw = response_items(DEMO / (platform + ".json"))[0]
        folder, report = export_rules(self.root, target, [raw])
        self.assertEqual(report["entries"][0]["status"], "candidate")
        path = folder / report["entries"][0]["candidate"] / "rule.yml"
        return target, raw, validate_rule(path), folder

    def test_all_raw_snapshots_preserved(self):
        for platform in ("sentinel", "xdr"):
            with self.subTest(platform=platform):
                target = self.target(platform)
                raw = response_items(DEMO / (platform + ".json"))
                folder, report = export_rules(self.root, target, raw)
                self.assertEqual(report["total"], 3)
                self.assertEqual(sum(e["status"] == "candidate" for e in report["entries"]), 1)
                for source, row in zip(raw, report["entries"]):
                    self.assertEqual(json.loads((folder / row["snapshot"]).read_text()), source)
                self.assertEqual(len(load_rules(self.root)), 2, "Import must not write deployable rules")

    def test_stage_candidate_and_preserve_native_id(self):
        t, raw, rule, folder = self.candidate("xdr")
        self.assertEqual(rule.remote_id, raw["id"])
        self.assertNotEqual(rule.id, rule.remote_id)
        original = len(load_rules(self.root))
        staged = stage_candidates(self.root, t, folder)
        self.assertEqual(len(staged), 1)
        self.assertEqual(len(load_rules(self.root)), original + 1)
        with self.assertRaisesRegex(ForgeError, "collision"):
            stage_candidates(self.root, t, folder)

    def test_stage_wrong_target(self):
        t, _, _, folder = self.candidate("sentinel")
        t["workspace"] = "changed-workspace"
        with self.assertRaisesRegex(ForgeError, "different target"):
            stage_candidates(self.root, t, folder)

    def test_duplicate_export_ids_are_all_review(self):
        t, raw, _, _ = self.candidate("xdr")
        _, report = export_rules(self.root, t, [raw, deepcopy(raw)])
        self.assertEqual([e["status"] for e in report["entries"]], ["review", "review"])

    def test_missing_export_page_rejected(self):
        f = self.root / "partial.json"
        f.write_text(json.dumps({"value": [], "@odata.nextLink": "https://graph.microsoft.com/next"}))
        with self.assertRaisesRegex(ForgeError, "unresolved"):
            response_items(f)

    def test_two_hundred_rules_paginated_read_only(self):
        target = self.target("xdr")
        sample = response_items(DEMO / "xdr.json")[0]
        records = []
        for i in range(200):
            raw = deepcopy(sample)
            raw["id"] = f"rule-{i}"
            records.append(raw)
        calls = []
        def transport(method, url, token, body=None, **kwargs):
            calls.append((method, url))
            self.assertEqual(method, "GET")
            if url == GRAPH_RULES:
                return {"value": records[:125], "@odata.nextLink": GRAPH_RULES+"?$skiptoken=example"}
            return {"value": records[125:]}
        client = Client(target, token_provider=lambda *_: "fake", transport=transport)
        gathered = client.inventory()
        self.assertEqual(gathered, records)
        folder, report = export_rules(self.root, target, gathered)
        self.assertEqual(sum(e["status"] == "candidate" for e in report["entries"]), 200)
        self.assertEqual(len(list((folder / "raw").glob("*.json"))), 200)
        self.assertEqual(len(calls), 2)

    def test_pagination_cross_origin_refused(self):
        target = self.target("xdr")
        calls = []
        def transport(method, url, token, body=None, **kwargs):
            calls.append(url)
            return {"value": [], "@odata.nextLink": "https://example.invalid/v1.0/security/rules/detectionRules"}
        with self.assertRaisesRegex(ForgeError, "pagination"):
            Client(target, token_provider=lambda *_: "fake", transport=transport).inventory()
        self.assertEqual(len(calls), 1)

    def test_pagination_loop_refused(self):
        target = self.target("xdr")
        with self.assertRaisesRegex(ForgeError, "repeated"):
            Client(target, token_provider=lambda *_: "fake",
                   transport=lambda *_a, **_kw: {"value": [], "@odata.nextLink": GRAPH_RULES}).inventory()

    def test_sentinel_pagination_scoped(self):
        t = self.target("sentinel")
        base = arm_workspace(t) + "/providers/Microsoft.SecurityInsights/alertRules"
        def transport(method, url, token, body=None, **kwargs):
            self.assertEqual(method, "GET")
            if "alertRules" not in url:
                return {"properties": {"customerId": t["workspace_id"]}}
            if "skiptoken" not in url:
                return {"value": [{"name": "first"}], "nextLink": base+"?api-version="+SENTINEL_API+"&skiptoken=2"}
            return {"value": [{"name": "second"}]}
        self.assertEqual(len(Client(t, token_provider=lambda *_: "fake", transport=transport).inventory()), 2)

    def test_existing_rule_adopt_xdr_only_metadata(self):
        t, raw, rule, _ = self.candidate("xdr")
        fake = FakeCloud(t, [rule])
        url = rule_url(t, rule)
        fake.remote[url] = raw
        client = Client(t, token_provider=lambda *_: "fake", transport=fake)
        changes = client.plan([rule])
        self.assertEqual(changes[0].action, "adopt")
        with self.assertRaisesRegex(ForgeError, "allow-adopt"):
            client.apply(changes, allow_enable=True, backup_dir=self.root/"backup")
        with self.assertRaisesRegex(ForgeError, "allow-enable"):
            client.apply(changes, allow_enable=False, allow_adopt=True, backup_dir=self.root/"backup")
        self.assertFalse(fake.writes())
        client.apply(changes, allow_enable=True, allow_adopt=True, backup_dir=self.root/"backup")
        self.assertEqual(fake.writes()[0][0], "PATCH")
        self.assertEqual(set(fake.writes()[0][2]), {"description"})
        self.assertEqual(client.plan([rule])[0].action, "unchanged")

    def test_existing_rule_adopt_sentinel_etag(self):
        t, raw, rule, _ = self.candidate("sentinel")
        fake = FakeCloud(t, [rule]); fake.remote[rule_url(t, rule)] = raw
        client = Client(t, token_provider=lambda *_: "fake", transport=fake)
        changes = client.plan([rule])
        self.assertEqual(changes[0].action, "adopt")
        client.apply(changes, allow_enable=True, allow_adopt=True, backup_dir=self.root/"backup")
        write = fake.writes()[0]
        self.assertEqual(write[0], "PUT")
        self.assertEqual(write[3]["headers"]["If-Match"], raw["etag"])
        self.assertTrue(write[2]["properties"]["enabled"])
        self.assertEqual(write[2]["properties"]["query"], raw["properties"]["query"])
        self.assertEqual(client.plan([rule])[0].action, "unchanged")

    def test_adopted_rule_with_new_custom_settings_refuses_update(self):
        t, raw, rule, _ = self.candidate("xdr")
        fake = FakeCloud(t, [rule]); url = rule_url(t, rule); fake.remote[url] = raw
        client = Client(t, token_provider=lambda *_: "fake", transport=fake)
        client.apply(client.plan([rule]), allow_enable=True, allow_adopt=True, backup_dir=self.root/"backup")
        fake.remote[url]["detectionAction"]["alertTemplate"]["customDetails"] = {"custom": "Something"}
        # Change a managed field, forcing a payload write that otherwise might drop the custom setting.
        d = yaml.safe_load(rule.path.read_text()); d["severity"] = "high"
        rule.path.write_text(yaml.safe_dump(d))
        with self.assertRaisesRegex(ForgeError, "unsupported remote configuration"):
            client.plan([validate_rule(rule.path)])

    def test_changed_remote_refuses_adoption(self):
        t, raw, rule, _ = self.candidate("xdr")
        raw["displayName"] = "Changed after import"
        fake = FakeCloud(t, [rule]); fake.remote[rule_url(t, rule)] = raw
        with self.assertRaisesRegex(ForgeError, "changed"):
            Client(t, token_provider=lambda *_: "fake", transport=fake).plan([rule])
        self.assertFalse(fake.writes())

    def test_changed_local_refuses_adoption(self):
        t, raw, rule, _ = self.candidate("xdr")
        d = yaml.safe_load(rule.path.read_text()); d["enabled"] = False
        rule.path.write_text(yaml.safe_dump(d))
        updated = validate_rule(rule.path)
        fake = FakeCloud(t, [updated]); fake.remote[rule_url(t, updated)] = raw
        with self.assertRaisesRegex(ForgeError, "changed"):
            Client(t, token_provider=lambda *_: "fake", transport=fake).plan([updated])

    def test_missing_imported_rule_never_created(self):
        t, _, rule, _ = self.candidate("xdr")
        fake = FakeCloud(t, [rule])
        with self.assertRaisesRegex(ForgeError, "refusing duplicate"):
            Client(t, token_provider=lambda *_: "fake", transport=fake).plan([rule])
        self.assertFalse(fake.writes())

    def test_unsupported_config_never_converted(self):
        t = self.target("sentinel")
        raw = response_items(DEMO/"sentinel.json")[0]
        raw["properties"]["suppressionEnabled"] = True
        with self.assertRaisesRegex(ForgeError, "suppressionEnabled"):
            evaluate(raw, t)

    def test_demo_export_directory_no_overwrite(self):
        t = self.target("xdr")
        path = self.root/"out"
        export_rules(self.root, t, [], path)
        with self.assertRaises(FileExistsError):
            export_rules(self.root, t, [], path)


if __name__ == "__main__":
    unittest.main()
