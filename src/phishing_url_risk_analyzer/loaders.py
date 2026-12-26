"""Batch input loaders: CSV and JSON files of URLs (local files only)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path


class InputError(ValueError):
    """Raised when a batch input file cannot be interpreted."""


def parse_csv_text(text: str) -> list[str]:
    """Parse CSV text. Uses a ``url`` column if present, else column one."""
    rows = [row for row in csv.reader(io.StringIO(text)) if row and any(c.strip() for c in row)]
    if not rows:
        return []
    header = [c.strip().lower() for c in rows[0]]
    if "url" in header:
        idx = header.index("url")
        return [row[idx].strip() for row in rows[1:] if len(row) > idx and row[idx].strip()]
    # Skip a lone header cell such as "link"/"urls" only if it is not URL-like.
    if len(rows) > 1 and rows[0][0].strip().lower() in {"link", "urls", "address"}:
        rows = rows[1:]
    return [row[0].strip() for row in rows if row[0].strip()]


def parse_json_text(text: str) -> list[str]:
    """Parse JSON: a list of strings/objects, or ``{"urls": [...]}``."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {exc}") from exc
    if isinstance(data, dict) and isinstance(data.get("urls"), list):
        data = data["urls"]
    if not isinstance(data, list):
        raise InputError("JSON input must be a list of URLs or an object with a 'urls' list")
    urls: list[str] = []
    for item in data:
        if isinstance(item, str):
            urls.append(item.strip())
        elif isinstance(item, dict) and isinstance(item.get("url"), str):
            urls.append(item["url"].strip())
        else:
            raise InputError("each JSON entry must be a URL string or an object with a 'url' field")
    return [u for u in urls if u]


def load_urls(path: str | Path) -> list[str]:
    """Load URLs from a .csv, .json, or plain-text (one URL per line) file."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot read input file '{file_path}': {exc.strerror or exc}") from exc
    suffix = file_path.suffix.lower()
    if suffix == ".csv":
        return parse_csv_text(text)
    if suffix == ".json":
        return parse_json_text(text)
    if suffix in {".txt", ""}:
        return [line.strip() for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")]
    raise InputError(f"unsupported input extension '{suffix}'; use .csv, .json or .txt")
