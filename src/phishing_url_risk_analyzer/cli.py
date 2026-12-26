"""Command-line interface. Never fetches the URLs it analyzes."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_many
from .loaders import InputError, load_urls
from .models import level_for_score
from .report import render_json, render_markdown, render_text

_LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_RENDERERS = {"json": render_json, "markdown": render_markdown, "text": render_text}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-url-risk-analyzer",
        description=(
            "Offline, explainable phishing-URL risk heuristics. URLs are "
            "inspected as strings only -- nothing is fetched or resolved."
        ),
        epilog=(
            "Examples:\n"
            "  phishing-url-risk-analyzer https://example.com/login\n"
            "  phishing-url-risk-analyzer --input examples/urls.csv --format markdown\n"
            "  phishing-url-risk-analyzer --input examples/urls.json --format json "
            "--output report.json --fail-on high"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("urls", nargs="*", help="URL(s) to analyze")
    parser.add_argument("-i", "--input", metavar="FILE",
                        help="batch input file (.csv with a url column, .json list, or .txt)")
    parser.add_argument("-f", "--format", choices=sorted(_RENDERERS), default="text",
                        help="report format (default: text)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to FILE instead of stdout")
    parser.add_argument("--fail-on", choices=sorted(_LEVEL_ORDER, key=_LEVEL_ORDER.get),
                        help="exit 1 if any URL reaches this risk level (for CI gates)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.input:
        try:
            urls.extend(load_urls(args.input))
        except InputError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not urls:
        parser.error("provide at least one URL or --input FILE")

    results = analyze_many(urls)
    rendered = _RENDERERS[args.format](results)
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write output: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {args.format} report for {len(results)} URL(s) to {args.output}",
              file=sys.stderr)
    else:
        sys.stdout.write(rendered)

    if args.fail_on:
        threshold = _LEVEL_ORDER[args.fail_on]
        if any(_LEVEL_ORDER[r.level] >= threshold for r in results):
            return 1
    return 0


# Re-exported for tests/callers that map a raw score to a level.
__all__ = ["build_parser", "main", "level_for_score"]
