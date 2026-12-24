"""Offline workflow, private target configuration and regression contracts."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from detectionforge.microsoft import init, target_config, ForgeError, read_yaml, load_rules
from detectionforge.microsoft_cli import main
from detectionforge.operations import resolve_target, setup_target
from detectionforge.fixtures import compile_cases

ROOT = Path(__file__).resolve().parents[1]
TENANT = "11111111-2222-3333-4444-555555555555"


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        init(self.root)

    def test_private_setup_leaves_public_defaults(self):
        original = (self.root / "forge.yml").read_bytes()
        setup_target(self.root, "xdr", "xdr-lab", {"tenant_id": TENANT})
        self.assertEqual((self.root / "forge.yml").read_bytes(), original)
        self.assertEqual(target_config(self.root, "xdr-lab", online=True)["tenant_id"], TENANT)
        self.assertIn("forge.local.yml", (self.root / ".gitignore").read_text().splitlines())

    def test_new_target_selected_over_placeholder(self):
        setup_target(self.root, "xdr", "my-lab", {"tenant_id": TENANT})
        self.assertEqual(resolve_target(self.root, "xdr", None), "my-lab")
        setup_target(self.root, "xdr", "second-lab", {"tenant_id": TENANT})
        with self.assertRaisesRegex(ForgeError, "explicitly"):
            resolve_target(self.root, "xdr", None)

    def test_setup_refuses_overwrite_without_replace(self):
        setup_target(self.root, "xdr", "xdr-lab", {"tenant_id": TENANT})
        with self.assertRaisesRegex(ForgeError, "--replace"):
            setup_target(self.root, "xdr", "xdr-lab", {"tenant_id": TENANT})
        setup_target(self.root, "xdr", "xdr-lab", {"tenant_id": TENANT}, replace=True)

    def test_setup_invalid_profile_leaves_no_local_file(self):
        with self.assertRaises(ForgeError):
            setup_target(self.root, "sentinel", "sentinel-lab", {"tenant_id": TENANT})
        self.assertFalse((self.root / "forge.local.yml").exists())

    def test_sentinel_setup_cli(self):
        original = (self.root / "forge.yml").read_bytes()
        with redirect_stdout(StringIO()), patch("detectionforge.microsoft_cli.Client", side_effect=AssertionError("unexpected cloud")):
            status = main(["--root", str(self.root), "setup", "sentinel",
                           "--tenant-id", TENANT, "--subscription-id", TENANT,
                           "--resource-group", "lab-rg", "--workspace", "lab-logs",
                           "--workspace-id", TENANT])
        self.assertEqual(status, 0)
        self.assertEqual(target_config(self.root, "sentinel-lab", online=True)["workspace_id"], TENANT)
        self.assertEqual((self.root / "forge.yml").read_bytes(), original)

    def test_setup_noninteractive_missing_value(self):
        with redirect_stderr(StringIO()), patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(main(["--root", str(self.root), "setup", "xdr"]), 1)
        self.assertFalse((self.root / "forge.local.yml").exists())

    def test_demo_never_connects_or_changes_project(self):
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        output = StringIO()
        with redirect_stdout(output), patch("detectionforge.microsoft_cli.Client", side_effect=AssertionError("unexpected cloud")):
            self.assertEqual(main(["--root", str(self.root), "demo"]), 0)
        after = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertIn("COMPILED (not executed)", output.getvalue())

    def test_demo_bundled_imports(self):
        output = StringIO()
        with redirect_stdout(output), patch("detectionforge.microsoft_cli.Client", side_effect=AssertionError("unexpected cloud")):
            self.assertEqual(main(["--root", str(ROOT), "demo"]), 0)
        self.assertIn("sentinel: 3 fictional rules imported", output.getvalue())
        self.assertIn("xdr: 3 fictional rules imported", output.getvalue())

    def test_updated_fixture_contracts(self):
        rules = {r.slug: r for r in load_rules(ROOT)}
        for name, count in {"legacy-auth-success": 20, "failed-sign-ins": 12,
                            "privileged-role-membership": 14, "powershell-encoded": 23,
                            "office-spawns-shell": 7}.items():
            with self.subTest(rule=name):
                self.assertGreaterEqual(len(compile_cases(rules[name])), count)
                self.assertFalse(rules[name].enabled)

    def test_encoded_regex_on_flag_fixtures(self):
        # Narrow local regex check, not a KQL execution or PowerShell parser test.
        folder = ROOT / "detections/xdr/powershell-encoded"
        query = (folder / "query.kql").read_text()
        literal = next(line.split('@"', 1)[1][:-1] for line in query.splitlines()
                       if "matches regex" in line)
        regex = re.compile(literal.replace('""', '"'))
        for case in read_yaml(folder / "cases.yml")["cases"]:
            if case["name"] == "unrelated process":
                continue  # file-name filter is evaluated only by real KQL
            with self.subTest(case=case["name"]):
                self.assertEqual(sum(bool(regex.search(row["ProcessCommandLine"])) for row in case["rows"]),
                                 case["expected"])


if __name__ == "__main__":
    unittest.main()
