import json
import tempfile
import unittest
from pathlib import Path

from phishing_url_risk_analyzer import analyze_many
from phishing_url_risk_analyzer.loaders import (
    InputError,
    load_urls,
    parse_csv_text,
    parse_json_text,
)
from phishing_url_risk_analyzer.report import (
    build_report,
    render_json,
    render_markdown,
    render_text,
)


class TestLoaders(unittest.TestCase):
    def test_csv_with_url_column(self):
        text = "note,url\nfirst,https://example.com/\nsecond,https://bit.ly/x\n"
        self.assertEqual(parse_csv_text(text),
                         ["https://example.com/", "https://bit.ly/x"])

    def test_csv_without_header_uses_first_column(self):
        text = "https://example.com/,ignored\nhttps://bit.ly/x,ignored\n"
        self.assertEqual(parse_csv_text(text),
                         ["https://example.com/", "https://bit.ly/x"])

    def test_csv_empty_and_blank_rows(self):
        self.assertEqual(parse_csv_text(""), [])
        self.assertEqual(parse_csv_text("url\n\nhttps://example.com/\n"),
                         ["https://example.com/"])

    def test_json_list_of_strings(self):
        self.assertEqual(parse_json_text('["https://example.com/"]'),
                         ["https://example.com/"])

    def test_json_objects_and_wrapper(self):
        self.assertEqual(parse_json_text('{"urls": [{"url": "https://example.com/"}]}'),
                         ["https://example.com/"])

    def test_json_invalid(self):
        with self.assertRaises(InputError):
            parse_json_text("{not json")
        with self.assertRaises(InputError):
            parse_json_text('{"nope": 1}')
        with self.assertRaises(InputError):
            parse_json_text("[42]")

    def test_load_urls_by_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_file = Path(tmp) / "urls.csv"
            csv_file.write_text("url\nhttps://example.com/\n", encoding="utf-8")
            txt_file = Path(tmp) / "urls.txt"
            txt_file.write_text("# comment\nhttps://bit.ly/x\n\n", encoding="utf-8")
            self.assertEqual(load_urls(csv_file), ["https://example.com/"])
            self.assertEqual(load_urls(txt_file), ["https://bit.ly/x"])
            with self.assertRaises(InputError):
                load_urls(Path(tmp) / "missing.csv")
            bad = Path(tmp) / "urls.xml"
            bad.write_text("<x/>", encoding="utf-8")
            with self.assertRaises(InputError):
                load_urls(bad)


class TestReports(unittest.TestCase):
    def setUp(self):
        self.results = analyze_many(
            ["https://example.com/", "https://paypa1.example.xyz/verify"]
        )

    def test_json_report_structure(self):
        report = json.loads(render_json(self.results))
        self.assertTrue(report["offline"])
        self.assertEqual(report["summary"]["total"], 2)
        self.assertEqual(sum(report["summary"]["by_level"].values()), 2)
        self.assertIn("disclaimer", report)
        finding = report["results"][1]["findings"][0]
        self.assertTrue({"code", "title", "weight", "detail", "evidence"} <= set(finding))

    def test_markdown_report(self):
        md = render_markdown(self.results)
        self.assertIn("# Phishing URL Risk Report", md)
        self.assertIn("| URL | Host | Score | Level | Findings |", md)
        self.assertIn("brand_leetspeak", md)
        self.assertIn("not prove a URL is safe", md)

    def test_markdown_escapes_pipes(self):
        results = analyze_many(["https://example.com/a|b"])
        self.assertIn("a\\|b", render_markdown(results))

    def test_text_report(self):
        text = render_text(self.results)
        self.assertIn("/100", text)
        self.assertIn("example.com", text)

    def test_empty_report(self):
        report = build_report([])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["summary"]["max_score"], 0)


if __name__ == "__main__":
    unittest.main()
