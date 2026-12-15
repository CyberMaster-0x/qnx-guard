import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from qnx_guard.cli import main
from qnx_guard.report import to_html, to_markdown
from qnx_guard.scanner import scan_path, scan_text

ROOT = Path(__file__).resolve().parent.parent


def rules(findings):
    return {f.rule for f in findings}


class DangerousFunctionTests(unittest.TestCase):
    def test_strcpy_and_gets_flagged(self):
        found = scan_text("strcpy(dst, src);\ngets(buf);\n")
        self.assertIn("dangerous-strcpy", rules(found))
        self.assertIn("dangerous-gets", rules(found))

    def test_safe_alternatives_not_flagged(self):
        found = scan_text('snprintf(buf, sizeof buf, "%s", src);\nfgets(buf, sizeof buf, stdin);\n')
        self.assertEqual(found, [])

    def test_system_is_critical(self):
        found = scan_text('system("reboot");\n')
        self.assertEqual(found[0].severity, "critical")

    def test_comment_and_string_mentions_ignored(self):
        found = scan_text('// never use strcpy here\nconst char *s = "strcpy is bad";\n')
        self.assertEqual(found, [])


class CheckedCallTests(unittest.TestCase):
    def test_unchecked_msgsend_flagged(self):
        found = scan_text("MsgSend(coid, &msg, sizeof msg, NULL, 0);\n")
        self.assertIn("unchecked-MsgSend", rules(found))

    def test_checked_msgsend_not_flagged(self):
        found = scan_text("if (MsgSend(coid, &msg, sizeof msg, NULL, 0) == -1) { fail(); }\n")
        self.assertNotIn("unchecked-MsgSend", rules(found))

    def test_assigned_channelcreate_not_flagged(self):
        found = scan_text("int chid = ChannelCreate(_NTO_CHF_DISCONNECT);\n")
        self.assertNotIn("unchecked-ChannelCreate", rules(found))


class CredentialAndIpcTests(unittest.TestCase):
    def test_hardcoded_password_flagged(self):
        found = scan_text('const char *password = "hunter2-secret";\n')
        self.assertIn("hardcoded-credential", rules(found))
        self.assertEqual(found[0].severity, "critical")

    def test_placeholder_password_ignored(self):
        found = scan_text('const char *password = "changeme";\n')
        self.assertNotIn("hardcoded-credential", rules(found))

    def test_writable_executable_memory_flagged(self):
        found = scan_text("void *p = mmap(0, 4096, PROT_WRITE | PROT_EXEC, MAP_SHARED, -1, 0);\n")
        self.assertIn("writable-executable-memory", rules(found))

    def test_channel_create_zero_flags_flagged(self):
        found = scan_text("int chid = ChannelCreate(0);\n")
        self.assertIn("ipc-channel-no-flags", rules(found))

    def test_format_string_flagged(self):
        found = scan_text("printf(user_input);\n")
        self.assertIn("format-string", rules(found))

    def test_printf_literal_not_flagged(self):
        found = scan_text('printf("server running\\n");\n')
        self.assertEqual(found, [])


class ExampleProjectTests(unittest.TestCase):
    def test_vulnerable_example_scores_low(self):
        result = scan_path(ROOT / "examples" / "vulnerable_app")
        self.assertGreaterEqual(len(result.findings), 10)
        self.assertLess(result.score, 40)
        self.assertEqual(result.grade, "F")

    def test_safe_example_scores_perfect(self):
        result = scan_path(ROOT / "examples" / "safe_app")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score, 100)
        self.assertEqual(result.grade, "A")


class ReportAndCliTests(unittest.TestCase):
    def test_markdown_report_contains_score_and_fix(self):
        result = scan_path(ROOT / "examples" / "vulnerable_app")
        md = to_markdown(result)
        self.assertIn("Safety score:", md)
        self.assertIn("dangerous-strcpy", md)
        self.assertIn("**Fix:**", md)

    def test_html_report_is_valid_shell(self):
        result = scan_path(ROOT / "examples" / "safe_app")
        page = to_html(result)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn("100/100", page)

    def test_cli_scan_and_fail_on(self):
        self.assertEqual(main(["scan", str(ROOT / "examples" / "safe_app")]), 0)
        self.assertEqual(
            main(["scan", str(ROOT / "examples" / "vulnerable_app"), "--fail-on", "high"]), 1)

    def test_cli_report_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            code = main(["report", str(ROOT / "examples" / "vulnerable_app"),
                         "--format", "html", "--output", str(out)])
            self.assertEqual(code, 0)
            self.assertIn("QNX Guard report", out.read_text())

    def test_cli_missing_path_returns_2(self):
        self.assertEqual(main(["scan", str(ROOT / "does-not-exist")]), 2)


if __name__ == "__main__":
    unittest.main()
