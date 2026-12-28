"""Shared JSON-import loading for parsers (sample / analyst exports).

Every JSON import is a list of objects (or ``{"entries": [...]}``) with
an ISO-8601 ``timestamp`` plus parser-specific fields. Dispatch between
formats happens by entry shape in ``parsers/__init__.py``.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from ..common import parse_iso_timestamp


def load_json_entries(path: str | Path, error_cls: type[ValueError]) -> list[dict]:
    """Load a JSON import file into a list of entry dicts."""
    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise error_cls(f"{path.name}: invalid JSON ({exc})") from exc
    if isinstance(payload, dict):
        payload = payload.get("entries", [])
    if not isinstance(payload, list):
        raise error_cls(f"{path.name}: expected a JSON list of entries")
    return [entry for entry in payload if isinstance(entry, dict)]


def entry_timestamp(entry: dict) -> datetime | None:
    """The entry's primary timestamp, or None if missing/invalid."""
    return parse_iso_timestamp(entry.get("timestamp"))
