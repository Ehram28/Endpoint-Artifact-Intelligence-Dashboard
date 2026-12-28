"""Artifact parsers + file-type detection for ingest."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ..models import ArtifactRecord
from .browser import BrowserError, parse_browser_history
from .evtx import EvtxError, parse_evtx_file, parse_logon_json
from .jumplist import (
    JumpListError,
    parse_automatic_destinations,
    parse_custom_destinations,
    parse_jumplist_json,
)
from .lnk import LnkError, parse_lnk
from .prefetch import PrefetchError, parse_prefetch
from .registry import (
    RegistryParseError,
    is_registry_json_entry,
    parse_registry_hive,
    parse_registry_json,
)

__all__ = [
    "BrowserError",
    "EvtxError",
    "JumpListError",
    "LnkError",
    "PrefetchError",
    "RegistryParseError",
    "detect_and_parse",
    "parse_automatic_destinations",
    "parse_browser_history",
    "parse_custom_destinations",
    "parse_evtx_file",
    "parse_jumplist_json",
    "parse_lnk",
    "parse_logon_json",
    "parse_prefetch",
    "parse_registry_hive",
    "parse_registry_json",
]

_SQLITE_HEADER = b"SQLite format 3\x00"
_CFB_HEADER = bytes.fromhex("d0cf11e0a1b11ae1")
_HIVE_NAMES = {"ntuser.dat", "system", "software", "sam", "security", "usrclass.dat"}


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


def _parse_json_import(path: Path) -> list[ArtifactRecord]:
    """Dispatch a JSON import by entry shape (evtx / jumplist / registry)."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: invalid JSON ({exc})") from exc
    entries = payload.get("entries", []) if isinstance(payload, dict) else payload
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{path.name}: JSON import must be a non-empty list")
    first = entries[0]
    if isinstance(first, dict) and "event_id" in first:
        return parse_logon_json(path)
    if is_registry_json_entry(first):
        return parse_registry_json(path)
    if isinstance(first, dict) and "target_path" in first:
        return parse_jumplist_json(path)
    raise ValueError(
        f"{path.name}: unrecognised JSON import shape "
        "(expected event_id, category, or target_path entries)"
    )


def detect_and_parse(path: str | Path) -> list[ArtifactRecord]:
    """Detect the artifact type of *path* and parse it.

    Returns a list of records (possibly empty). Raises ValueError with a
    clear message for unrecognised or corrupt files.
    """
    path = Path(path)
    name = path.name.lower()
    suffix = path.suffix.lower()

    if name.endswith(".automaticdestinations-ms"):
        return parse_automatic_destinations(path)
    if name.endswith(".customdestinations-ms"):
        return parse_custom_destinations(path)
    if suffix == ".pf":
        return [parse_prefetch(path)]
    if suffix == ".lnk":
        return [parse_lnk(path)]
    if suffix == ".evtx":
        return parse_evtx_file(path)
    if suffix == ".json":
        return _parse_json_import(path)
    if name in _HIVE_NAMES or suffix in (".dat", ".hive"):
        return parse_registry_hive(path)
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
    if head[:4] == b"regf":
        return parse_registry_hive(path)
    if head == _CFB_HEADER:
        return parse_automatic_destinations(path)
    raise ValueError(f"{path.name}: unrecognised artifact type")
