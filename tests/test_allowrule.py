"""allowrule tests. Every planted secret in this file is an obvious fake."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import allowrule  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

FAKE_GHP = "ghp_" + "demo" + "0123456789" + "abcdef"
FAKE_SK = "sk-" + "demo" + "0123456789" + "abcdef"
FAKE_AKIA = "AKIA" + "DEMO" + "0123456789" + "ABCDEF"
FAKE_SBP = "sbp_" + "demo" + "0123456789" + "abcdef"


class TestScan(unittest.TestCase):
    def test_key_value_password_found(self):
        text = "Bash(PGPASSWORD=fake-db-pass-123 psql -h db.example.com -U app)"
        found = allowrule.find_secrets_in_text(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "env_assignment")
        self.assertEqual(found[0]["var_hint"], "PGPASSWORD")

    def test_clean_rule_has_no_findings(self):
        self.assertEqual(allowrule.find_secrets_in_text("Bash(npm run build)"), [])
        self.assertEqual(allowrule.find_secrets_in_text("Bash(git status)"), [])

    def test_github_token_found(self):
        text = "Bash(curl https://api.github.com -H 'Authorization: Bearer " + FAKE_GHP + "')"
        found = allowrule.find_secrets_in_text(text)
        self.assertGreaterEqual(len(found), 1)
        kinds = [f["kind"] for f in found]
        self.assertTrue("github_token" in kinds or "bearer_token" in kinds)

    def test_url_password_found(self):
        text = "Bash(psql postgres://app:fake-pg-pass-456@db.example.com:5432/orders)"
        found = allowrule.find_secrets_in_text(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "url_password")
        self.assertEqual(found[0]["var_hint"], "PGPASSWORD")

    def test_bearer_token_found(self):
        text = "Bash(curl -H 'Authorization: Bearer " + FAKE_SK + "' https://x.example.com)"
        found = allowrule.find_secrets_in_text(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "bearer_token")

    def test_flag_password_found(self):
        text = "Bash(mysql --password=fake-mysql-pass-1 -u root)"
        found = allowrule.find_secrets_in_text(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "flag_value")
        self.assertEqual(found[0]["var_hint"], "PASSWORD")

    def test_aws_key_found(self):
        found = allowrule.find_secrets_in_text("Bash(export " + FAKE_AKIA + ")")
        self.assertGreaterEqual(len(found), 1)
        self.assertTrue(any(f["kind"] == "aws_access_key" for f in found))

    def test_supabase_key_found(self):
        found = allowrule.find_secrets_in_text("Bash(SUPABASE_KEY=" + FAKE_SBP + " node app.js)")
        self.assertGreaterEqual(len(found), 1)
        self.assertTrue(any(f["kind"] == "supabase_key" for f in found))

    def test_placeholder_not_a_secret(self):
        text = "Bash(PGPASSWORD=${PGPASSWORD} psql -h db.example.com -U app)"
        self.assertEqual(allowrule.find_secrets_in_text(text), [])
        text = "Bash(curl -H 'Authorization: Bearer ${API_TOKEN}')"
        self.assertEqual(allowrule.find_secrets_in_text(text), [])

    def test_short_values_ignored(self):
        self.assertEqual(allowrule.find_secrets_in_text("Bash(cmd --token=abc)"), [])
        self.assertEqual(allowrule.find_secrets_in_text("Bash(ping -c 4 example.com)"), [])

    def test_mask_never_contains_secret(self):
        text = "Bash(PGPASSWORD=fake-db-pass-123 psql -h db.example.com -U app)"
        found = allowrule.find_secrets_in_text(text)
        spans = [(f["start"], f["end"]) for f in found]
        masked = allowrule.mask_text(text, spans)
        self.assertNotIn("fake-db-pass-123", masked)
        self.assertIn("PGPASSWORD=", masked)

    def test_scan_leaky_fixture(self):
        result = allowrule.scan_settings_file(FIXTURES / "leaky-settings.local.json")
        self.assertIsNone(result["error"])
        findings = result["findings"]
        self.assertGreaterEqual(len(findings), 4)
        kinds = set(f["kind"] for f in findings)
        self.assertIn("env_assignment", kinds)
        self.assertTrue(kinds & {"bearer_token", "github_token"})
        self.assertIn("url_password", kinds)
        self.assertTrue(kinds & {"env_value", "openai_key"})
        for f in findings:
            self.assertIn("value", f)
            shown = allowrule.format_finding(f)
            self.assertNotIn("value", shown)
            self.assertTrue(shown["value_fingerprint"].startswith("sha256:"))

    def test_scan_clean_fixture(self):
        result = allowrule.scan_settings_file(FIXTURES / "clean-settings.local.json")
        self.assertEqual(result["findings"], [])
        self.assertIsNone(result["error"])

    def test_scan_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.local.json"
            path.write_text("{not json", encoding="utf-8")
            result = allowrule.scan_settings_file(path)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["findings"], [])

    def test_discover_settings_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            claude_dir = Path(tmp) / ".claude"
            claude_dir.mkdir()
            local = claude_dir / "settings.local.json"
            shared = claude_dir / "settings.json"
            local.write_text("{}", encoding="utf-8")
            shared.write_text("{}", encoding="utf-8")
            result = allowrule.discover_settings_files(tmp)
            self.assertIn(local, result)
            self.assertIn(shared, result)
            self.assertEqual(result, sorted(result))


FAKE_PG_PASS = "fake-db-pass-123"
FAKE_URL_PASS = "fake-pg-pass-456"
CLEAN_RULE = "Bash(npm run build)"


def leaky_settings_text():
    data = {
        "permissions": {
            "allow": [
                "Bash(PGPASSWORD=" + FAKE_PG_PASS + " psql -h db.example.com -U app)",
                "Bash(psql postgres://app:" + FAKE_URL_PASS + "@db.example.com:5432/orders)",
                CLEAN_RULE,
            ]
        }
    }
    return json.dumps(data, indent=2) + "\n"


def clean_settings_text():
    data = {"permissions": {"allow": [CLEAN_RULE, "Bash(git status)"]}}
    return json.dumps(data, indent=2) + "\n"


def write_settings(directory, text, subdir=".claude", name="settings.local.json"):
    folder = Path(directory) / subdir if subdir else Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def run_git(cwd, *args):
    import subprocess

    return subprocess.run(
        ["git"] + list(args),
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


def init_repo(cwd):
    run_git(cwd, "init")
    run_git(cwd, "config", "user.email", "test@example.com")
    run_git(cwd, "config", "user.name", "Test User")
    run_git(cwd, "config", "commit.gpgsign", "false")


class TestRewrite(unittest.TestCase):
    def test_rewrite_replaces_each_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_settings(tmp, leaky_settings_text())
            result = allowrule.rewrite_settings_file(path)
            self.assertIsNone(result["error"])
            self.assertEqual(result["changed"], 2)
            text = path.read_text(encoding="utf-8")
            self.assertIn("${PGPASSWORD}", text)
            self.assertIn("${PGPASSWORD_2}", text)
            self.assertNotIn(FAKE_PG_PASS, text)
            self.assertNotIn(FAKE_URL_PASS, text)
            rules = json.loads(text)["permissions"]["allow"]
            self.assertEqual(rules[2], CLEAN_RULE)
            backup = Path(str(path) + ".bak")
            self.assertTrue(backup.exists())
            backup_text = backup.read_text(encoding="utf-8")
            self.assertIn(FAKE_PG_PASS, backup_text)
            self.assertIn(FAKE_URL_PASS, backup_text)

    def test_rewrite_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_settings(tmp, leaky_settings_text())
            allowrule.rewrite_settings_file(path)
            scan = allowrule.scan_settings_file(path)
            self.assertEqual(len(scan["findings"]), 0)
            again = allowrule.rewrite_settings_file(path)
            self.assertEqual(again["changed"], 0)

    def test_rewrite_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = leaky_settings_text()
            path = write_settings(tmp, original)
            result = allowrule.rewrite_settings_file(path, dry_run=True)
            self.assertGreaterEqual(result["changed"], 1)
            self.assertFalse(Path(str(path) + ".bak").exists())
            self.assertEqual(path.read_bytes(), original.encode("utf-8"))

    def test_rewrite_refuses_without_force_when_backup_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = leaky_settings_text()
            path = write_settings(tmp, original)
            first = allowrule.rewrite_settings_file(path)
            self.assertIsNone(first["error"])
            path.write_text(original, encoding="utf-8")
            second = allowrule.rewrite_settings_file(path)
            self.assertIsNotNone(second["error"])
            self.assertIn("backup", second["error"])
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            forced = allowrule.rewrite_settings_file(path, force=True)
            self.assertIsNone(forced["error"])
            self.assertGreaterEqual(forced["changed"], 1)

    def test_rewrite_emits_no_secret_in_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_settings(tmp, leaky_settings_text())
            result = allowrule.rewrite_settings_file(path, dry_run=True)
            joined = " ".join(
                entry["before"] + " " + entry["after"] for entry in result["diff"]
            )
            self.assertTrue(joined)
            self.assertNotIn(FAKE_PG_PASS, joined)
            self.assertNotIn(FAKE_URL_PASS, joined)

    def test_rewrite_env_block(self):
        fake_value = "sk-demo" + "0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            text = json.dumps({"env": {"DEMO_API_TOKEN": fake_value}}, indent=2) + "\n"
            path = write_settings(tmp, text, subdir=None, name="settings.json")
            result = allowrule.rewrite_settings_file(path)
            self.assertIsNone(result["error"])
            self.assertGreaterEqual(result["changed"], 1)
            new_text = path.read_text(encoding="utf-8")
            self.assertNotIn(fake_value, new_text)
            self.assertEqual(json.loads(new_text)["env"]["DEMO_API_TOKEN"], "${OPENAI_API_KEY}")


class TestHistory(unittest.TestCase):
    def test_history_audit_on_fixture_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp)
            path = write_settings(tmp, leaky_settings_text())
            run_git(tmp, "add", ".")
            run_git(tmp, "commit", "-m", "add settings")
            data = json.loads(path.read_text(encoding="utf-8"))
            data["permissions"]["allow"].append("Bash(git log)")
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            run_git(tmp, "add", ".")
            run_git(tmp, "commit", "-m", "update settings")
            audit = allowrule.history_audit(path)
            self.assertIsNone(audit["error"])
            self.assertGreaterEqual(len(audit["commits"]), 2)
            self.assertTrue(audit["tracked"])
            self.assertTrue(audit["secret_in_history"])
            dump = json.dumps(audit)
            self.assertNotIn(FAKE_PG_PASS, dump)
            self.assertNotIn(FAKE_URL_PASS, dump)

    def test_history_audit_clean_file_not_in_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp)
            (Path(tmp) / "README.md").write_text("unrelated\n", encoding="utf-8")
            run_git(tmp, "add", "README.md")
            run_git(tmp, "commit", "-m", "initial")
            path = write_settings(tmp, clean_settings_text())
            audit = allowrule.history_audit(path)
            self.assertEqual(audit["commits"], [])
            self.assertFalse(audit["secret_in_history"])

    def test_check_ignore_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp)
            path = write_settings(tmp, leaky_settings_text())
            (Path(tmp) / ".gitignore").write_text(
                ".claude/settings.local.json\n", encoding="utf-8"
            )
            run_git(tmp, "add", ".gitignore")
            run_git(tmp, "commit", "-m", "ignore settings")
            status = allowrule.check_ignore_status(path)
            self.assertTrue(status["ignored"])
            self.assertTrue(status["covered_by_repo_ignore"])
        with tempfile.TemporaryDirectory() as tmp:
            init_repo(tmp)
            path = write_settings(tmp, leaky_settings_text())
            status = allowrule.check_ignore_status(path)
            self.assertFalse(status["ignored"])
            self.assertFalse(status["tracked"])


class TestHook(unittest.TestCase):
    def test_hook_script_contains_allowrule(self):
        self.assertIn("allowrule", allowrule.HOOK_SCRIPT)
        self.assertIn("scan", allowrule.HOOK_SCRIPT)

    def test_install_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".git", "hooks"))
            hook_path = allowrule.install_hook(Path(tmp))
            self.assertTrue(os.path.exists(hook_path))
            self.assertTrue(os.access(hook_path, os.X_OK))
            self.assertEqual(
                Path(hook_path).read_text(encoding="utf-8"), allowrule.HOOK_SCRIPT
            )


class TestCLI(unittest.TestCase):
    def run_main(self, argv):
        import contextlib
        import io

        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = allowrule.main(argv)
        return code, out.getvalue()

    def test_cli_scan_clean_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_settings(tmp, clean_settings_text())
            code, _out = self.run_main(["scan", str(tmp)])
        self.assertEqual(code, 0)

    def test_cli_scan_leaky_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_settings(tmp, leaky_settings_text())
            code, out = self.run_main(["scan", str(tmp)])
        self.assertEqual(code, 1)
        self.assertNotIn(FAKE_PG_PASS, out)
        self.assertNotIn(FAKE_URL_PASS, out)

    def test_cli_scan_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_settings(tmp, leaky_settings_text())
            code, out = self.run_main(["scan", "--json", str(tmp)])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertGreaterEqual(report["total_findings"], 1)
        for entry in report["files"]:
            for finding in entry["findings"]:
                self.assertNotIn("value", finding)
        self.assertNotIn(FAKE_PG_PASS, out)
        self.assertNotIn(FAKE_URL_PASS, out)

    def test_cli_rewrite_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_settings(tmp, leaky_settings_text())
            code, _out = self.run_main(["rewrite", "--dry-run", str(path)])
            self.assertEqual(code, 0)
            self.assertIn(FAKE_PG_PASS, path.read_text(encoding="utf-8"))

    def test_cli_no_subcommand_returns_2(self):
        code, _out = self.run_main([])
        self.assertEqual(code, 2)

    def test_cli_bad_path_returns_2(self):
        code, _out = self.run_main(["scan", "/nonexistent-dir-xyz-123"])
        self.assertEqual(code, 2)

    def test_cli_version_flag(self):
        import contextlib
        import io

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                allowrule.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
