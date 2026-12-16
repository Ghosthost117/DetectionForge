"""Strict, deterministic rule validation and event matching. No query execution."""
import json
import re
from pathlib import Path


class ValidationError(ValueError):
    """Invalid rule or fixture contract."""


FIELDS = {
    'event_type': str, 'outcome': str, 'authorized': bool,
    'cross_tenant': bool, 'external_destination': bool,
    'risk_level': str, 'mfa_satisfied': bool, 'operation': str,
}
SEVERITIES = {'low', 'medium', 'high', 'critical'}
RULE_KEYS = {'id', 'title', 'description', 'severity', 'domain', 'attack', 'conditions'}


def require(ok, message):
    if not ok:
        raise ValidationError(message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate JSON key: {key}')
        result[key] = value
    return result


def read_json(path):
    try:
        return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
    except (OSError, ValueError) as exc:
        raise ValidationError(f'{path}: {exc}') from exc


def validate_rule(rule):
    require(isinstance(rule, dict) and set(rule) == RULE_KEYS, 'invalid rule fields')
    for key in ('id', 'title', 'description', 'severity', 'domain'):
        require(isinstance(rule[key], str) and bool(rule[key].strip()), f'invalid {key}')
    require(re.fullmatch(r'DF-\d{3}', rule['id']) is not None, 'invalid rule id')
    require(rule['severity'] in SEVERITIES, 'invalid severity')
    require(rule['domain'] in {'ai', 'enterprise'}, 'invalid domain')
    require(isinstance(rule['attack'], list) and all(isinstance(x, str) and re.fullmatch(r'T\d{4}(\.\d{3})?', x) for x in rule['attack']), 'invalid ATT&CK IDs')
    require(len(set(rule['attack'])) == len(rule['attack']), 'duplicate ATT&CK IDs')
    require(isinstance(rule['conditions'], list) and bool(rule['conditions']), 'conditions must be nonempty')
    for cond in rule['conditions']:
        require(isinstance(cond, dict) and set(cond) == {'field', 'op', 'value'}, 'invalid condition fields')
        field, op, value = cond['field'], cond['op'], cond['value']
        require(isinstance(field, str) and field in FIELDS, 'unknown event field')
        require(isinstance(op, str) and op in {'eq', 'in'}, 'unsupported operator')
        expected = FIELDS[field]
        if op == 'eq':
            require(type(value) is expected, f'{field}: wrong value type')
        else:
            require(isinstance(value, list) and bool(value) and all(type(v) is expected for v in value), f'{field}: invalid in-list')
    require(any(c['field'] == 'event_type' and c['op'] == 'eq' for c in rule['conditions']), 'event_type equality is required')
    return rule


def load_rules(directory):
    paths = sorted(Path(directory).glob('*.json'))
    require(bool(paths), 'no rule files found')
    rules = [validate_rule(read_json(p)) for p in paths]
    ids = [r['id'] for r in rules]
    require(len(ids) == len(set(ids)), 'duplicate rule IDs')
    return sorted(rules, key=lambda r: r['id'])


def matches(rule, event):
    """All predicates must match; missing or incorrectly typed fields never match."""
    for c in rule['conditions']:
        field, op, value = c['field'], c['op'], c['value']
        if field not in event or type(event[field]) is not FIELDS[field]:
            return False
        actual = event[field]
        if not (actual == value if op == 'eq' else actual in value):
            return False
    return True


def evaluate(rules, event):
    return sorted(r['id'] for r in rules if matches(r, event))


def load_cases(path, rules):
    cases = read_json(Path(path))
    require(isinstance(cases, list) and bool(cases), 'no fixture cases')
    known = {r['id'] for r in rules}
    seen = set()
    for c in cases:
        require(isinstance(c, dict) and set(c) == {'name', 'event', 'expected'}, 'invalid fixture fields')
        name = c['name']
        require(isinstance(name, str) and bool(name.strip()) and name not in seen, 'invalid or duplicate case name')
        seen.add(name)
        require(isinstance(c['event'], dict), f'{name}: event must be an object')
        expected = c['expected']
        require(isinstance(expected, list) and all(isinstance(i, str) and i in known for i in expected), f'{name}: unknown expected rule')
        require(len(expected) == len(set(expected)), f'{name}: duplicate expected rule')
    return cases


def run_cases(rules, cases):
    """Exact-match regression tests, including a coverage gate for each rule."""
    results = []
    for c in cases:
        actual = evaluate(rules, c['event'])
        expected = sorted(c['expected'])
        results.append({'name': c['name'], 'expected': expected, 'actual': actual, 'passed': actual == expected})
    coverage = []
    for rule in rules:
        rid = rule['id']
        event_types = {c['value'] for c in rule['conditions'] if c['field'] == 'event_type' and c['op'] == 'eq'}
        positive = sum(rid in c['expected'] for c in cases)
        negative = sum(rid not in c['expected'] and isinstance(c['event'].get('event_type'), str) and c['event']['event_type'] in event_types for c in cases)
        coverage.append({'id': rid, 'positive': positive, 'same_type_negative': negative, 'covered': positive > 0 and negative > 0})
    return {'passed': all(r['passed'] for r in results) and all(c['covered'] for c in coverage), 'cases': results, 'coverage': coverage}


def coverage_report(rules):
    return {technique: [r['id'] for r in rules if technique in r['attack']]
            for technique in sorted({t for r in rules for t in r['attack']})}
