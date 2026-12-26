import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from phishing_url_risk_analyzer.cli import build_parser, main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_help_lists_options(self):
        help_text = build_parser().format_help()
        for token in ("--input", "--format", "--output", "--fail-on"):
            self.assertIn(token, help_text)

    def test_single_url_text(self):
        code, out, _ = run_cli(["https://example.com/"])
        self.assertEqual(code, 0)
        self.assertIn("0/100", out)

    def test_json_format(self):
        code, out, _ = run_cli(["--format", "json", "https://bit.ly/x"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["total"], 1)

    def test_markdown_format(self):
        code, out, _ = run_cli(["--format", "markdown", "https://example.com/"])
        self.assertEqual(code, 0)
        self.assertIn("# Phishing URL Risk Report", out)

    def test_batch_input_and_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            batch = Path(tmp) / "urls.json"
            batch.write_text('["https://example.com/", "https://bit.ly/x"]',
                             encoding="utf-8")
            output = Path(tmp) / "report.md"
            code, _, err = run_cli(
                ["--input", str(batch), "--format", "markdown",
                 "--output", str(output)]
            )
            self.assertEqual(code, 0)
            self.assertIn("wrote markdown report", err)
            self.assertIn("bit.ly", output.read_text(encoding="utf-8"))

    def test_missing_input_file_is_error_2(self):
        code, _, err = run_cli(["--input", "/nonexistent/urls.csv"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_fail_on_threshold(self):
        code, _, _ = run_cli(["--fail-on", "high",
                              "https://paypal.com@185.220.1.9/login"])
        self.assertEqual(code, 1)
        code, _, _ = run_cli(["--fail-on", "high", "https://example.com/"])
        self.assertEqual(code, 0)

    def test_no_urls_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
