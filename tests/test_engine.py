import copy
import tempfile
import unittest
from pathlib import Path
from detectionforge.engine import (ValidationError, coverage_report, evaluate,
    load_cases, load_rules, matches, read_json, run_cases, validate_rule)

ROOT = Path(__file__).resolve().parents[1]


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.rules = load_rules(ROOT / 'rules')
        self.cases = load_cases(ROOT / 'fixtures/cases.json', self.rules)
        self.by_id = {r['id']: r for r in self.rules}
        self.rule = copy.deepcopy(self.by_id['DF-001'])

    def test_fixture_suite(self):
        self.assertTrue(run_cases(self.rules, self.cases)['passed'])

    def test_baseline_rule_ids(self):
        self.assertTrue({'DF-001', 'DF-002', 'DF-003', 'DF-004'} <= set(self.by_id))

    def test_missing_field(self):
        self.assertFalse(matches(self.by_id['DF-004'], {'event_type': 'tool_call', 'outcome': 'allowed'}))

    def test_wrong_type(self):
        self.assertFalse(matches(self.by_id['DF-004'], {'event_type': 'tool_call', 'outcome': 'allowed', 'authorized': 0}))

    def test_wrong_event_type(self):
        self.assertEqual(evaluate(self.rules, {'event_type': 'heartbeat', 'authorized': False, 'outcome': 'allowed'}), [])

    def test_unknown_rule_key(self):
        self.rule['unexpected'] = True
        with self.assertRaises(ValidationError): validate_rule(self.rule)

    def test_unknown_operator(self):
        self.rule['conditions'][0]['op'] = 'eval'
        with self.assertRaises(ValidationError): validate_rule(self.rule)

    def test_unknown_field(self):
        self.rule['conditions'][0]['field'] = 'mystery'
        with self.assertRaises(ValidationError): validate_rule(self.rule)

    def test_empty_conditions(self):
        self.rule['conditions'] = []
        with self.assertRaises(ValidationError): validate_rule(self.rule)

    def test_wrong_condition_type(self):
        self.rule['conditions'][0]['value'] = False
        with self.assertRaises(ValidationError): validate_rule(self.rule)

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rule.json'
            path.write_text('{"id": 1, "id": 2}')
            with self.assertRaises(ValidationError): read_json(path)

    def test_no_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError): load_rules(tmp)

    def test_duplicate_rule_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = (ROOT / 'rules/df-001.json').read_text()
            for name in ('a.json', 'b.json'): (Path(tmp) / name).write_text(source)
            with self.assertRaises(ValidationError): load_rules(tmp)

    def test_bad_expectation_fails(self):
        self.cases[0]['expected'] = []
        self.assertFalse(run_cases(self.rules, self.cases)['passed'])

    def test_missing_positive_coverage_fails(self):
        cases = [c for c in self.cases if 'DF-004' not in c['expected']]
        self.assertFalse(run_cases(self.rules, cases)['passed'])

    def test_missing_negative_coverage_fails(self):
        cases = [c for c in self.cases if c['event'].get('event_type') != 'tool_call' or c['expected']]
        self.assertFalse(run_cases(self.rules, cases)['passed'])

    def test_coverage_mapping(self):
        self.assertIn('DF-001', coverage_report(self.rules)['T1114.003'])

    def test_no_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cases.json'
            path.write_text('[]')
            with self.assertRaises(ValidationError): load_cases(path, self.rules)

    def test_unknown_expected_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cases.json'
            path.write_text('[{"name":"x","event":{},"expected":["DF-999"]}]')
            with self.assertRaises(ValidationError): load_cases(path, self.rules)
