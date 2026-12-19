"""Fixture compilation/contract tests (the live KQL service is mocked)."""
from pathlib import Path
import tempfile
import unittest

import yaml

from detectionforge.cloud import Client, LOGS
from detectionforge.fixtures import compile_cases, execute_case, run_cases
from detectionforge.microsoft import ForgeError, init, load_rules, target_config

ROOT = Path(__file__).resolve().parents[1]


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        init(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def demo(self, slug):
        return next(r for r in load_rules(ROOT) if r.slug == slug)

    def test_scaffold_includes_editable_cases(self):
        rules = load_rules(self.root)
        self.assertEqual(len(run_cases(rules, require=True)["cases"]), 4)

    def test_every_bundled_rule_has_positive_and_negative_cases(self):
        rules = [r for r in load_rules(ROOT) if r.path.with_name("cases.yml").is_file()]
        self.assertGreaterEqual(len(rules), 16)
        out = run_cases(rules, require=True)
        self.assertGreaterEqual(len(out["cases"]), 54)
        self.assertTrue(all(r["status"] == "compiled" for r in out["cases"]))

    def test_pipeline_replace_real_table(self):
        rule = self.demo("failed-sign-ins")
        cases = compile_cases(rule)
        self.assertTrue(cases[0].query.startswith("datatable("))
        self.assertIn("FailedAttempts >= 10", cases[0].query)
        self.assertNotIn("SigninLogs", cases[0].query)
        self.assertTrue(cases[0].query.endswith("ForgeCount=count()"))

    def test_live_mock_pass_and_failure(self):
        rule = self.demo("mshta-remote-content")
        t = target_config(self.root,"xdr-lab")
        query_bodies = []
        def transport(method,url,token,body=None,**kw):
            self.assertEqual(method,"POST")
            self.assertTrue(url.endswith("/runHuntingQuery"))
            self.assertIn("datatable(",body["Query"])
            query_bodies.append(body)
            return {"results":[{"ForgeCount":1}]}
        client = Client(t,token_provider=lambda *_:"fake",transport=transport)
        result = run_cases([rule],client)
        self.assertFalse(result["passed"])
        self.assertTrue(any(c["status"] == "fail" for c in result["cases"]))
        self.assertEqual(len(query_bodies),len(compile_cases(rule)))

    def test_sentinel_fixture_result_contract(self):
        rule = self.demo("failed-sign-ins")
        t = target_config(self.root,"sentinel-lab")
        client = Client(t,token_provider=lambda *_:"fake",transport=lambda *_a,**_kw:
                        {"tables":[{"name":"PrimaryResult","columns":[{"name":"ForgeCount"}],"rows":[[3]]}]})
        self.assertEqual(execute_case(client,rule,compile_cases(rule)[0]),3)

    def test_bad_live_count_is_error(self):
        rule = self.demo("mshta-remote-content")
        t = target_config(self.root,"xdr-lab")
        client = Client(t,token_provider=lambda *_:"fake",transport=lambda *_a,**_kw:
                        {"results":[{"ForgeCount":"1"}]})
        self.assertFalse(run_cases([rule],client)["passed"])

    def test_fixture_mismatched_columns_rejected(self):
        rule = next(r for r in load_rules(self.root) if r.platform == "sentinel")
        d = yaml.safe_load(self.demo("failed-sign-ins").path.with_name("cases.yml").read_text())
        d["cases"][0]["rows"][0]["unexpected"] = "bad"
        rule.path.with_name("cases.yml").write_text(yaml.safe_dump(d))
        with self.assertRaisesRegex(ForgeError,"exactly"):
            compile_cases(rule)

    def test_fixture_no_negative_rejected(self):
        rule = next(r for r in load_rules(self.root) if r.platform == "sentinel")
        d = yaml.safe_load(self.demo("failed-sign-ins").path.with_name("cases.yml").read_text())
        for c in d["cases"]:
            c["expected"]=1
        rule.path.with_name("cases.yml").write_text(yaml.safe_dump(d))
        with self.assertRaisesRegex(ForgeError,"positive and negative"):
            compile_cases(rule)


if __name__ == "__main__":
    unittest.main()
