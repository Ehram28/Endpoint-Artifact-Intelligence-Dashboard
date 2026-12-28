"""Artifact parsers + file-type detection for ingest."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from ..models import ArtifactRecord
from .browser import BrowserError, parse_browser_history
from .evtx import EvtxError, parse_evtx_file, parse_logon_json
from .lnk import LnkError, parse_lnk
from .prefetch import PrefetchError, parse_prefetch

__all__ = [
    "BrowserError",
    "EvtxError",
    "LnkError",
    "PrefetchError",
    "detect_and_parse",
    "parse_browser_history",
    "parse_evtx_file",
    "parse_lnk",
    "parse_logon_json",
    "parse_prefetch",
]

_SQLITE_HEADER = b"SQLite format 3\x00"


def _is_browser_history(path: Path) -> bool:
    """True if *path* is a SQLite DB containing Chrome's urls table."""
    try:
        with path.open("rb") as fh:
            if fh.read(len(_SQLITE_HEADER)) != _SQLITE_HEADER:
                return False
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='urls'"
            ).fetchone()
            return row is not None
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return False


def detect_and_parse(path: str | Path) -> list[ArtifactRecord]:
    """Detect the artifact type of *path* and parse it.

    Returns a list of records (possibly empty). Raises ValueError with a
    clear message for unrecognised or corrupt files.
    """
    path = Path(path)
    suffix = path.suffix.lower()

    if suffix == ".pf":
        return [parse_prefetch(path)]
    if suffix == ".lnk":
        return [parse_lnk(path)]
    if suffix == ".evtx":
        return parse_evtx_file(path)
    if suffix == ".json":
        return parse_logon_json(path)
    if suffix in (".sqlite", ".db") or path.name == "History" or _is_browser_history(path):
        return parse_browser_history(path)

    # Last resort: sniff magic bytes for extension-less evidence files.
    try:
        head = path.read_bytes()[:8]
    except OSError as exc:
        raise ValueError(f"{path.name}: cannot read file ({exc})") from exc
    if head[:4] == b"MAM\x04" or head[4:8] == b"SCCA":
        return [parse_prefetch(path)]
    if head[:4] == b"\x4c\x00\x00\x00":
        return [parse_lnk(path)]
    if head[:7] == b"ElfFile":
        return parse_evtx_file(path)
    raise ValueError(f"{path.name}: unrecognised artifact type")
