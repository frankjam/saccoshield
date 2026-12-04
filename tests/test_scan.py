import json
import unittest

from saccoshield import demo
from saccoshield.checks import daraja_test_callback
from saccoshield.cli import main
from saccoshield.report import render_markdown
from saccoshield.scan import run_scan


def scan_demo(vulnerable: bool):
    server = demo.serve(0, vulnerable)
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/api/health"
        return run_scan(url, rate_limit_path="/api/login", burst=10, callback_path="/mpesa/callback", timeout=5)
    finally:
        server.shutdown()
        server.server_close()


def problems(report):
    return {f.check for f in report.problems}


class VulnerableDemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = scan_demo(vulnerable=True)

    def test_finds_every_planted_weakness(self):
        expected = {"https", "nosniff", "server_disclosure", "cors", "exposed_path", "api_docs", "rate_limit", "callback"}
        self.assertTrue(expected <= problems(self.report), problems(self.report))

    def test_cors_with_credentials_is_high(self):
        cors = next(f for f in self.report.problems if f.check == "cors")
        self.assertEqual(cors.severity, "high")

    def test_both_planted_files_found(self):
        paths = {f.location for f in self.report.problems if f.check == "exposed_path"}
        self.assertEqual(paths, {"/.env", "/actuator/env"})

    def test_grade_is_low(self):
        self.assertEqual(self.report.grade, "D")


class HardenedDemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = scan_demo(vulnerable=False)

    def test_only_transport_problem_remains(self):
        # the demo runs on plain http://localhost, so only HTTPS is expected to fail
        self.assertEqual(problems(self.report), {"https"})

    def test_rate_limit_and_callback_pass(self):
        passed = {f.check for f in self.report.passed}
        self.assertTrue({"rate_limit", "callback", "cors", "exposed_path"} <= passed)


class ReportTest(unittest.TestCase):
    def test_bilingual_passport(self):
        md = render_markdown(scan_demo(vulnerable=True))
        self.assertIn("Security passport", md)
        self.assertIn("Pasipoti ya Usalama", md)
        self.assertIn("Jinsi ya kurekebisha", md)

    def test_json_has_fingerprint(self):
        data = json.loads(scan_demo(vulnerable=False).to_json())
        self.assertEqual(len(data["fingerprint"]), 64)

    def test_test_callback_never_reports_a_payment(self):
        cb = daraja_test_callback()["Body"]["stkCallback"]
        self.assertEqual(cb["ResultCode"], 1032)  # cancelled by user: no money moves
        self.assertNotIn("CallbackMetadata", cb)


class CliTest(unittest.TestCase):
    def test_refuses_without_authorisation(self):
        self.assertEqual(main(["scan", "http://127.0.0.1:1/"]), 2)

    def test_rejects_bad_url(self):
        self.assertEqual(main(["scan", "ftp://example.org", "--i-am-authorized"]), 2)


if __name__ == "__main__":
    unittest.main()
