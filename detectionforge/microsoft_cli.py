"""Three-step detection-as-code CLI for Microsoft Sentinel and Defender XDR."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from .cloud import Client
from .onboarding import export_rules, response_items, stage_candidates
from .operations import resolve_target, diagnostics, setup_target
from .fixtures import run_cases as run_kql_cases
from .microsoft import ForgeError, init, load_rules, new_rule, payload, target_config, target_fingerprint


def summary(rules, mode):
    return {"mode": mode, "rules": [{"id": r.id, "platform": r.platform,
                                    "name": r.manifest["name"], "status": "pass",
                                    "enabled": r.enabled} for r in rules]}


def markdown_report(report):
    lines = ["## DetectionForge — " + report["mode"], "",
             "| Platform | Detection | Result | Enabled |",
             "| --- | --- | --- | --- |"]
    for row in report.get("rules", report.get("changes", [])):
        name = row.get("name", row.get("rule", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {row['platform']} | {name} | {row.get('status', row.get('action'))} | {row['enabled']} |")
    return "\n".join(lines) + "\n"


def report_to_ci(report):
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(markdown_report(report))


def parser():
    p = argparse.ArgumentParser(prog="forge", description=__doc__)
    p.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default current directory)")
    p.add_argument("--version", action="version", version="DetectionForge 0.3.1")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Create starter Sentinel and XDR rules and target config")
    sub.add_parser("demo", help="Try the complete offline workflow in a temporary project")
    setup = sub.add_parser("setup", help="Configure a lab target locally; prompts for missing identifiers")
    setup.add_argument("platform", choices=("sentinel", "xdr"))
    setup.add_argument("--target", help="Profile name (default sentinel-lab or xdr-lab)")
    setup.add_argument("--tenant-id")
    setup.add_argument("--subscription-id")
    setup.add_argument("--resource-group")
    setup.add_argument("--workspace")
    setup.add_argument("--workspace-id")
    setup.add_argument("--replace", action="store_true", help="Replace an existing local profile")
    new = sub.add_parser("new", help="Scaffold one disabled detection")
    new.add_argument("platform", choices=("sentinel", "xdr"))
    new.add_argument("slug")
    new.add_argument("--title")
    new.add_argument("--query", type=Path, help="Copy an existing KQL file into the new rule")
    imp = sub.add_parser("import", help="Read existing rules; export exact snapshots and reviewable candidates")
    imp.add_argument("platform", choices=("sentinel", "xdr"))
    imp.add_argument("--target")
    imp.add_argument("--from-file", type=Path, help="Import a saved complete API JSON export instead of connecting")
    imp.add_argument("--output", type=Path, help="New output directory (default private forge-out/imports)")
    imp.add_argument("--json", action="store_true")
    stage = sub.add_parser("onboard", help="Stage compatible import candidates locally; no cloud writes")
    stage.add_argument("platform", choices=("sentinel", "xdr"))
    stage.add_argument("--target")
    stage.add_argument("--from", dest="source", required=True, type=Path)
    select = stage.add_mutually_exclusive_group(required=True)
    select.add_argument("--rule", help="Candidate directory slug")
    select.add_argument("--all", action="store_true", help="Stage all compatible candidates")
    catalog = sub.add_parser("catalog", aliases=["list"], help="List local detections and fixture availability")
    catalog.add_argument("--platform", choices=("sentinel", "xdr"))
    catalog.add_argument("--json", action="store_true")
    doctor = sub.add_parser("doctor", help="Check local configuration and Azure CLI availability")
    doctor.add_argument("--json", action="store_true")
    fixture = sub.add_parser("test", help="Compile synthetic KQL scenarios, optionally execute against a lab")
    fixture.add_argument("--target")
    fixture.add_argument("--platform", choices=("sentinel", "xdr"))
    fixture.add_argument("--rule")
    fixture.add_argument("--live", action="store_true")
    fixture.add_argument("--require-fixtures", action="store_true")
    fixture.add_argument("--json", action="store_true")
    fixture.add_argument("--include-kql", action="store_true", help="Include compiled KQL in JSON report")
    check = sub.add_parser("check", help="Validate rule metadata and lightweight KQL lint")
    check.add_argument("--live", action="store_true", help="Run read-only cloud query smoke checks")
    check.add_argument("--target", help="Named target from forge.yml (required with --live)")
    check.add_argument("--rule", help="Only check the named detection slug (with --target)")
    check.add_argument("--json", action="store_true")
    deploy = sub.add_parser("deploy", aliases=["plan"], help="Compile or plan rules; apply only on explicit request")
    deploy.add_argument("--target", required=True)
    deploy.add_argument("--rule", help="Only deploy the named detection slug")
    deploy.add_argument("--online", action="store_true", help="Read remote rules and show create/update/no-op")
    deploy.add_argument("--apply", action="store_true", help="Perform cloud writes after live schema checks")
    deploy.add_argument("--confirm", help="Repeat exact target name to authorize writes")
    deploy.add_argument("--verify-fixtures", action="store_true", help="Require live passing fixture cases for all pending rules before write")
    deploy.add_argument("--allow-adopt", action="store_true", help="Explicitly permit first-time ownership adoption")
    deploy.add_argument("--adopt-only", action="store_true", help="Select only first-time adoption changes (online)")
    deploy.add_argument("--allow-enable", action="store_true", help="Allow changes to rules configured enabled")
    deploy.add_argument("--json", action="store_true", help="Print structured report (includes desired KQL offline)")
    return p


def offline_demo(root):
    """Run the shipped sample data without using the configured tenant or cloud client."""
    rules = load_rules(root)
    tested = [r for r in rules if r.path.with_name("cases.yml").is_file()]
    print("DetectionForge demo — offline, no credentials or cloud writes")
    print(f"1. VALIDATE: {len(rules)} manifests linted; {len(tested)} with fixtures.")
    report = run_kql_cases(tested, require=True)
    print(f"2. TEST: {len(report['cases'])} synthetic scenarios COMPILED (not executed).")
    with TemporaryDirectory(prefix="forge-demo-") as temporary:
        lab = Path(temporary)
        init(lab)
        for platform in ("sentinel", "xdr"):
            target = target_config(lab, f"{platform}-lab")
            sample = root / "fixtures" / "import" / f"{platform}.json"
            if sample.is_file():
                folder, inventory = export_rules(lab, target, response_items(sample))
                staged = stage_candidates(lab, target, folder)
                print(f"   {platform}: {len(inventory['entries'])} fictional rules imported; {len(staged)} candidate(s) staged.")
            for rule in [r for r in load_rules(lab) if r.platform == platform]:
                payload(rule)
    for rule in rules:
        payload(rule)
    print(f"3. PLAN: {len(rules)} project detections compiled into native API payloads.")
    print("Next: forge catalog, forge setup sentinel (or xdr), then forge import.")
    print("Demo complete. Your project and Microsoft tenant were not changed.")
    return 0


def main(argv=None):
    args = parser().parse_args(argv)
    root = args.root.resolve()
    try:
        if args.command == "demo":
            return offline_demo(root)
        if args.command == "setup":
            fields = {"tenant_id": "Entra tenant GUID"}
            sentinel_fields = {"subscription_id": "Azure subscription GUID", "resource_group": "Resource group",
                               "workspace": "Log Analytics workspace name", "workspace_id": "Log Analytics workspace GUID"}
            if args.platform == "sentinel":
                fields.update(sentinel_fields)
            elif any(getattr(args, key) is not None for key in sentinel_fields):
                raise ForgeError("Sentinel workspace options are not used for XDR")
            if not (root / "forge.yml").is_file():
                raise ForgeError("Run forge init in an empty project, or run setup from the repository root")
            values = {}
            for key, prompt in fields.items():
                value = getattr(args, key)
                if value is None:
                    if not sys.stdin.isatty():
                        raise ForgeError("Missing --" + key.replace("_", "-") + "; supply it or run interactively")
                    value = input(prompt + ": ")
                values[key] = value.strip()
            name = args.target or args.platform + "-lab"
            setup_target(root, args.platform, name, values, args.replace)
            print(f"Configured {name} in git-ignored forge.local.yml; no authentication or cloud calls performed.")
            print("Next: forge doctor, authenticate your lab identity, then forge import " + args.platform + " --target " + name)
            return 0
        if args.command == "init":
            init(root)
            print("Initialized forge.yml and two disabled starter rules. Next: edit the KQL, then forge check.")
            return 0
        if args.command == "new":
            path = new_rule(root, args.platform, args.slug, args.title, args.query)
            print(f"Created {path.relative_to(root)}/rule.yml and query.kql (disabled)." + (" Editable cases.yml included." if not args.query else " Add cases.yml for your query."))
            return 0
        if args.command == "doctor":
            report = diagnostics(root)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print("Azure CLI:", "available" if report["azure_cli"] else "not detected (explicit tokens also supported)")
                for row in report["targets"]:
                    print(f"{row['target']}: {row['detail']}")
                print("Local configuration only; no credentials or cloud access verified.")
            return 0
        if args.command in ("import", "onboard"):
            target_name = resolve_target(root, args.platform, args.target)
            target = target_config(root, target_name, online=(args.command == "import" and not args.from_file))
            if args.command == "onboard":
                staged = stage_candidates(root, target, args.source, args.rule)
                for item in staged:
                    print("STAGED", item)
                print(f"{len(staged)} candidate(s) staged; no cloud writes. Review and run an online plan.")
                return 0
            items = response_items(args.from_file) if args.from_file else Client(target).inventory()
            folder, report = export_rules(root, target, items, args.output)
            counts = {status: sum(r["status"] == status for r in report["entries"])
                      for status in ("candidate", "review", "already-managed")}
            if args.json:
                print(json.dumps({"output": str(folder), **counts, **report}, indent=2))
            else:
                print(f"Imported {len(items)} existing rules (read-only); {counts['candidate']} compatible candidates, "
                      f"{counts['review']} require review, {counts['already-managed']} already managed.")
                print(f"Review: {folder / 'inventory.md'} (machine-readable inventory.json also available)")
                print(f'Review before staging: forge onboard {args.platform} --target {target_name} --from "{folder}" --all')
            return 0
        rules = load_rules(root)
        if args.command in ("catalog", "list"):
            rows = [{"platform": r.platform, "rule": r.slug, "name": r.manifest["name"],
                     "severity": r.manifest["severity"], "enabled": r.enabled,
                     "imported": bool(r.origin), "fixtures": r.path.with_name("cases.yml").is_file()}
                    for r in rules if not args.platform or r.platform == args.platform]
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                for r in rows:
                    print(f"{r['platform']:8} {r['severity']:14} {'enabled ' if r['enabled'] else 'disabled'} "
                          f"{r['rule']} {'[fixtures]' if r['fixtures'] else ''} {'[imported]' if r['imported'] else ''}")
                print(f"{len(rows)} detection(s)")
            return 0
        if args.command == "test":
            client = None
            if args.live and not args.target:
                raise ForgeError("--live requires an explicit --target")
            if args.target:
                target = target_config(root, args.target, online=args.live)
                if args.platform and args.platform != target["platform"]:
                    raise ForgeError("Target platform mismatch")
                args.platform = target["platform"]
                if args.live:
                    client = Client(target)
                    client.verify_workspace()
            rules = [r for r in rules if (not args.platform or r.platform == args.platform)
                     and (not args.rule or r.slug == args.rule)
                     and (not args.target or not r.origin or r.origin["target_fingerprint"] == target_fingerprint(target))]
            report = run_kql_cases(rules, client, args.require_fixtures, args.include_kql)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for row in report["cases"]:
                    tail = f"expected={row['expected']}" + (f" actual={row['actual']}" if 'actual' in row else "")
                    print(f"{row['status'].upper():8} {row['platform']}/{row['rule']} — {row['case']} ({tail})")
                    if "error" in row:
                        print("  " + row["error"])
                print(f"{len(report['cases'])} cases; {len(report['missing'])} rule(s) without fixtures. {report['mode']}.")
                if not args.live:
                    print("Offline compilation only; no KQL executed.")
            return 0 if report["passed"] else 1
        if args.command == "check":
            if args.rule and not args.target:
                raise ForgeError("--rule requires --target")
            if args.live and not args.target:
                raise ForgeError("--live requires --target")
            if args.target:
                target = target_config(root, args.target, online=args.live)
                rules = [r for r in rules if r.platform == target["platform"] and (not args.rule or r.slug == args.rule)
                         and (not r.origin or r.origin["target_fingerprint"] == target_fingerprint(target))]
                if not rules:
                    raise ForgeError("No rules for this target")
            if args.live:
                client = Client(target)
                client.verify_workspace()
                for r in rules:
                    client.smoke(r)
            report = summary(rules, "Live query schema check" if args.live else "Offline manifest + KQL lint")
            report_to_ci(report)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for r in rules:
                    print(f"PASS {r.platform}/{r.slug}")
                print(f"{len(rules)} rules passed. " + ("Live result columns verified; no detection accuracy claim."
                      if args.live else "Static lint only; KQL has not been executed."))
            return 0
        if args.command == "plan" and args.apply:
            raise ForgeError("forge plan is read-only; use deploy to apply")
        if args.allow_adopt and (not args.apply or not (args.rule or args.adopt_only)):
            raise ForgeError("--allow-adopt requires --apply and either --rule or --adopt-only")
        if args.verify_fixtures and not args.apply:
            raise ForgeError("--verify-fixtures requires --apply; use forge test --live for read-only testing")
        if args.adopt_only and not (args.online or args.apply):
            raise ForgeError("--adopt-only requires --online or --apply")
        if args.apply and args.confirm != args.target:
            raise ForgeError("--apply requires --confirm with the exact target name")
        if not args.apply and (args.confirm or args.allow_enable):
            raise ForgeError("--confirm and --allow-enable are valid only with --apply")
        target = target_config(root, args.target, online=args.online or args.apply)
        rules = [r for r in rules if r.platform == target["platform"] and (not args.rule or r.slug == args.rule)
                         and (not r.origin or r.origin["target_fingerprint"] == target_fingerprint(target))]
        if args.adopt_only:
            rules = [r for r in rules if r.origin]
        if not rules:
            raise ForgeError("No rules for this target")
        if not (args.online or args.apply):
            report = {"mode": "Offline compile (no cloud connection)", "target": args.target,
                      "changes": [{"id": r.id, "rule": r.slug, "platform": r.platform,
                                   "action": "compile-adoption" if r.origin else "compile", "enabled": r.enabled,
                                   "remote_id": r.remote_id,
                                   "desired": payload(r)} for r in rules]}
        else:
            client = Client(target)
            changes = client.plan(rules)
            if args.adopt_only:
                changes = [c for c in changes if c.action == "adopt"]
            report = {"mode": "Online plan (no rule writes)", "target": args.target,
                      "changes": [c.summary() for c in changes]}
            if args.apply:
                # Show plan on stderr before writing; no tokens or raw records.
                print(json.dumps(report, indent=2), file=sys.stderr)
                if args.verify_fixtures:
                    pending = [c.rule for c in changes if c.action != "unchanged"]
                    if pending:
                        results = run_kql_cases(pending, client, require=True)
                        if not results["passed"]:
                            raise ForgeError("Live synthetic KQL fixtures failed; no rule writes attempted")
                        print(f"{len(results['cases'])} synthetic fixture cases passed.", file=sys.stderr)
                receipts = client.apply(changes, allow_enable=args.allow_enable,
                                        backup_dir=root / "forge-out" / "backups", allow_adopt=args.allow_adopt)
                report["mode"] = "Apply"
                report["applied"] = receipts
        report_to_ci(report)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for c in report["changes"]:
                fields = ", ".join(c.get("changed_fields", []))
                print(f"{c['action'].upper():9} {c['platform']}/{c['rule']} "
                      f"(enabled={str(c['enabled']).lower()})" + (f" — {fields}" if fields else ""))
            print(report["mode"] + f" · {len(rules)} rule(s) · target {args.target}")
            if args.apply:
                print(f"{len(report['applied'])} write(s) reported success. Re-run online plan to verify.")
            elif not args.online:
                print("Run again with --json for the API payload, or --online for a remote diff.")
        return 0
    except (EOFError, KeyboardInterrupt):
        print("FORGE: setup cancelled", file=sys.stderr)
        return 1
    except (ForgeError, OSError) as exc:
        print(f"FORGE ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
