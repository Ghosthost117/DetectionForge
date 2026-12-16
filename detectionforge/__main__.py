"""CLI exits nonzero on malformed rules, missing coverage or mismatched fixtures."""
import argparse
import json
import sys
from .engine import ValidationError, coverage_report, load_cases, load_rules, run_cases


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['validate', 'test', 'coverage'])
    parser.add_argument('--rules', default='rules')
    parser.add_argument('--fixtures', default='fixtures/cases.json')
    args = parser.parse_args(argv)
    try:
        rules = load_rules(args.rules)
        if args.command == 'validate':
            print(f'Validated {len(rules)} rules.')
        elif args.command == 'coverage':
            print(json.dumps({'attack_mapping': coverage_report(rules), 'unmapped': [r['id'] for r in rules if not r['attack']]}, indent=2))
        else:
            report = run_cases(rules, load_cases(args.fixtures, rules))
            for case in report['cases']:
                print(f"{'PASS' if case['passed'] else 'FAIL'} {case['name']}: expected={case['expected']} actual={case['actual']}")
            for row in report['coverage']:
                print(f"{'PASS' if row['covered'] else 'FAIL'} coverage {row['id']}: {row['positive']} positive, {row['same_type_negative']} same-type negative")
            print(f"{sum(c['passed'] for c in report['cases'])}/{len(report['cases'])} fixture cases passed.")
            return 0 if report['passed'] else 1
    except ValidationError as exc:
        print(f'Validation failed: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
