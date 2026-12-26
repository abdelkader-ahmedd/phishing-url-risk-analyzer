"""Data models for explainable URL risk findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Finding:
    """One heuristic hit. ``weight`` is its contribution to the score."""

    code: str
    title: str
    weight: int
    detail: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AnalysisResult:
    """Result for a single URL. Score is capped at 100."""

    url: str
    normalized_url: str
    scheme: str
    host: str
    score: int
    level: str
    findings: list[Finding] = field(default_factory=list)
    parse_error: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [finding.to_dict() for finding in self.findings]
        return data


def level_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"
