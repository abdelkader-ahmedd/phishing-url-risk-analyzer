"""Offline, explainable phishing-URL risk analyzer (stdlib only)."""

__version__ = "1.0.0"

from .analyzer import analyze_many, analyze_url, levenshtein
from .models import AnalysisResult, Finding

__all__ = [
    "AnalysisResult",
    "Finding",
    "__version__",
    "analyze_many",
    "analyze_url",
    "levenshtein",
]
