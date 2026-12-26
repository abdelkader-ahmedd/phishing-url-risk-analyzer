"""Deterministic JSON / Markdown / text reports (no timestamps)."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import AnalysisResult

DISCLAIMER = (
    "Offline heuristic triage only. A low score does not prove a URL is safe, "
    "and a high score does not prove it is malicious. Verify through an "
    "independent, trusted channel before entering credentials."
)


def build_report(results: list[AnalysisResult]) -> dict:
    levels = Counter(r.level for r in results)
    return {
        "tool": "phishing-url-risk-analyzer",
        "version": __version__,
        "offline": True,
        "summary": {
            "total": len(results),
            "by_level": {level: levels.get(level, 0)
                         for level in ("low", "medium", "high", "critical")},
            "max_score": max((r.score for r in results), default=0),
        },
        "results": [r.to_dict() for r in results],
        "disclaimer": DISCLAIMER,
    }


def render_json(results: list[AnalysisResult]) -> str:
    return json.dumps(build_report(results), indent=2, ensure_ascii=False) + "\n"


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(results: list[AnalysisResult]) -> str:
    report = build_report(results)
    summary = report["summary"]
    lines = [
        "# Phishing URL Risk Report",
        "",
        f"Offline heuristic analysis of {summary['total']} URL(s). "
        f"Max score: {summary['max_score']}/100.",
        "",
        "| URL | Host | Score | Level | Findings |",
        "| --- | --- | ---: | --- | ---: |",
    ]
    for r in results:
        lines.append(
            f"| `{_escape_cell(r.url)}` | `{_escape_cell(r.host or '-')}` "
            f"| {r.score} | {r.level} | {len(r.findings)} |"
        )
    for r in results:
        lines += ["", f"## {r.score}/100 ({r.level}) — `{_escape_cell(r.url)}`", ""]
        if r.parse_error:
            lines.append(f"Parse note: {r.parse_error}")
            lines.append("")
        if not r.findings:
            lines.append("No heuristic findings. This is not a safety guarantee.")
        for finding in r.findings:
            evidence = f" Evidence: `{_escape_cell(finding.evidence)}`." if finding.evidence else ""
            lines.append(
                f"- **+{finding.weight} {finding.title}** (`{finding.code}`): "
                f"{finding.detail}{evidence}"
            )
    lines += ["", f"> {DISCLAIMER}", ""]
    return "\n".join(lines)


def render_text(results: list[AnalysisResult]) -> str:
    lines: list[str] = []
    for r in results:
        lines.append(f"{r.score:3d}/100 [{r.level:8s}] {r.url}")
        for finding in r.findings:
            lines.append(f"      +{finding.weight:<3d} {finding.title}: {finding.detail}")
        if not r.findings:
            lines.append("      no heuristic findings (not a safety guarantee)")
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines) + "\n"
