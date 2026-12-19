"""Three-step detection-as-code CLI for Microsoft Sentinel and Defender XDR."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .cloud import Client
from .microsoft import ForgeError, init, load_rules, new_rule, payload, target_config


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
    p.add_argument("--version", action="version", version="DetectionForge 0.2.0")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Create starter Sentinel and XDR rules and target config")
    new = sub.add_parser("new", help="Scaffold one disabled detection")
    new.add_argument("platform", choices=("sentinel", "xdr"))
    new.add_argument("slug")
    new.add_argument("--title")
    new.add_argument("--query", type=Path, help="Copy an existing KQL file into the new rule")
    check = sub.add_parser("check", help="Validate rule metadata and lightweight KQL lint")
    check.add_argument("--live", action="store_true", help="Run read-only cloud query smoke checks")
    check.add_argument("--target", help="Named target from forge.yml (required with --live)")
    check.add_argument("--rule", help="Only check the named detection slug (with --target)")
    check.add_argument("--json", action="store_true")
    deploy = sub.add_parser("deploy", help="Compile or plan rules; apply only on explicit request")
    deploy.add_argument("--target", required=True)
    deploy.add_argument("--rule", help="Only deploy the named detection slug")
    deploy.add_argument("--online", action="store_true", help="Read remote rules and show create/update/no-op")
    deploy.add_argument("--apply", action="store_true", help="Perform cloud writes after live schema checks")
    deploy.add_argument("--confirm", help="Repeat exact target name to authorize writes")
    deploy.add_argument("--allow-enable", action="store_true", help="Allow changes to rules configured enabled")
    deploy.add_argument("--json", action="store_true", help="Print structured report (includes desired KQL offline)")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    root = args.root.resolve()
    try:
        if args.command == "init":
            init(root)
            print("Initialized forge.yml and two disabled starter rules. Next: edit the KQL, then forge check.")
            return 0
        if args.command == "new":
            path = new_rule(root, args.platform, args.slug, args.title, args.query)
            print(f"Created {path.relative_to(root)}/rule.yml and query.kql (disabled).")
            return 0
        rules = load_rules(root)
        if args.command == "check":
            if args.rule and not args.target:
                raise ForgeError("--rule requires --target")
            if args.live and not args.target:
                raise ForgeError("--live requires --target")
            if args.target:
                target = target_config(root, args.target, online=args.live)
                rules = [r for r in rules if r.platform == target["platform"] and (not args.rule or r.slug == args.rule)]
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
        if args.apply and args.confirm != args.target:
            raise ForgeError("--apply requires --confirm with the exact target name")
        if not args.apply and (args.confirm or args.allow_enable):
            raise ForgeError("--confirm and --allow-enable are valid only with --apply")
        target = target_config(root, args.target, online=args.online or args.apply)
        rules = [r for r in rules if r.platform == target["platform"] and (not args.rule or r.slug == args.rule)]
        if not rules:
            raise ForgeError("No rules for this target")
        if not (args.online or args.apply):
            report = {"mode": "Offline compile (no cloud connection)", "target": args.target,
                      "changes": [{"id": r.id, "rule": r.slug, "platform": r.platform,
                                   "action": "compile", "enabled": r.enabled,
                                   "desired": payload(r)} for r in rules]}
        else:
            client = Client(target)
            changes = client.plan(rules)
            report = {"mode": "Online plan (no rule writes)", "target": args.target,
                      "changes": [c.summary() for c in changes]}
            if args.apply:
                # Show plan on stderr before writing; no tokens or raw records.
                print(json.dumps(report, indent=2), file=sys.stderr)
                receipts = client.apply(changes, allow_enable=args.allow_enable,
                                        backup_dir=root / "forge-out" / "backups")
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
    except (ForgeError, OSError) as exc:
        print(f"FORGE ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
