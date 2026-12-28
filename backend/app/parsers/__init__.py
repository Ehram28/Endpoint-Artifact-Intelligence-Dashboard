"""Artifact parsers + file-type detection for ingest."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ..models import ArtifactRecord
from .amcache import AmcacheError, parse_amcache_hive, parse_amcache_json
from .browser import BrowserError, parse_browser_history
from .evtx import EvtxError, parse_evtx_file, parse_logon_json
from .jumplist import (
    JumpListError,
    parse_automatic_destinations,
    parse_custom_destinations,
    parse_jumplist_json,
)
from .lnk import LnkError, parse_lnk
from .mft import MftError, parse_mft_file, parse_mft_json
from .prefetch import PrefetchError, parse_prefetch
from .recyclebin import (
    RecycleBinError,
    parse_recyclebin_i,
    parse_recyclebin_json,
)
from .registry import (
    RegistryParseError,
    is_registry_json_entry,
    parse_registry_hive,
    parse_registry_json,
)
from .shellbags import (
    ShellBagsError,
    parse_shellbags_hive,
    parse_shellbags_json,
)
from .shimcache import (
    ShimCacheError,
    parse_shimcache_file,
    parse_shimcache_hive,
    parse_shimcache_json,
)
from .win_timeline import (
    WinTimelineError,
    parse_activities_cache,
    parse_win_timeline_json,
)

__all__ = [
    "AmcacheError",
    "BrowserError",
    "EvtxError",
    "JumpListError",
    "LnkError",
    "MftError",
    "PrefetchError",
    "RecycleBinError",
    "RegistryParseError",
    "ShellBagsError",
    "ShimCacheError",
    "WinTimelineError",
    "detect_and_parse",
    "parse_activities_cache",
    "parse_amcache_hive",
    "parse_amcache_json",
    "parse_automatic_destinations",
    "parse_browser_history",
    "parse_custom_destinations",
    "parse_evtx_file",
    "parse_jumplist_json",
    "parse_lnk",
    "parse_logon_json",
    "parse_mft_file",
    "parse_mft_json",
    "parse_prefetch",
    "parse_recyclebin_i",
    "parse_recyclebin_json",
    "parse_registry_hive",
    "parse_registry_json",
    "parse_shellbags_hive",
    "parse_shellbags_json",
    "parse_shimcache_file",
    "parse_shimcache_hive",
    "parse_shimcache_json",
    "parse_win_timeline_json",
]

_SQLITE_HEADER = b"SQLite format 3\x00"
_CFB_HEADER = bytes.fromhex("d0cf11e0a1b11ae1")
_HIVE_NAMES = {"ntuser.dat", "system", "software", "sam", "security", "usrclass.dat"}


def _sqlite_tables(path: Path) -> set[str]:
    """Table names in a SQLite file, or empty set if not SQLite."""
    try:
        with path.open("rb") as fh:
            if fh.read(len(_SQLITE_HEADER)) != _SQLITE_HEADER:
                return set()
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        finally:
            conn.close()
    except (OSError, sqlite3.Error):
        return set()


def _parse_hive_combined(path: Path) -> list[ArtifactRecord]:
    """Run every hive-based parser over one hive file.

    A SYSTEM hive yields registry + ShimCache records, NTUSER.DAT
    yields registry + ShellBags, Amcache.hve yields Amcache records.
    A sub-parser failing (e.g. corrupt AppCompatCache blob) does not
    discard the records the others found.
    """
    records: list[ArtifactRecord] = []
    errors: list[ValueError] = []
    for parser in (
        parse_registry_hive,
        parse_shimcache_hive,
        parse_shellbags_hive,
        parse_amcache_hive,
    ):
        try:
            records.extend(parser(path))
        except ValueError as exc:
            errors.append(exc)
    if not records and errors:
        raise errors[0]
    records.sort(key=lambda r: r.timestamp)
    return records


def _parse_json_import(path: Path) -> list[ArtifactRecord]:
    """Dispatch a JSON import by entry shape."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: invalid JSON ({exc})") from exc
    entries = payload.get("entries", []) if isinstance(payload, dict) else payload
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{path.name}: JSON import must be a non-empty list")
    first = entries[0]
    if isinstance(first, dict):
        if "event_id" in first:
            return parse_logon_json(path)
        if is_registry_json_entry(first):
            return parse_registry_json(path)
        if "original_path" in first:
            return parse_recyclebin_json(path)
        if "sha1" in first:
            return parse_amcache_json(path)
        if "folder_path" in first:
            return parse_shellbags_json(path)
        if "record_number" in first:
            return parse_mft_json(path)
        if "activity_type" in first:
            return parse_win_timeline_json(path)
        if "executable_path" in first:
            return parse_shimcache_json(path)
        if "target_path" in first:
            return parse_jumplist_json(path)
    raise ValueError(
        f"{path.name}: unrecognised JSON import shape (expected event_id, "
        "category, original_path, sha1, folder_path, record_number, "
        "activity_type, executable_path, or target_path entries)"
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
    if suffix == ".json":
        return _parse_json_import(path)
    if name.startswith("$i") and len(name) > 2:
        return [parse_recyclebin_i(path)]
    if name == "$mft" or suffix == ".mft":
        return parse_mft_file(path)
    if name == "amcache.hve":
        return parse_amcache_hive(path)
    if name == "activitiescache.db":
        return parse_activities_cache(path)
    if "appcompatcache" in name or "shimcache" in name:
        return parse_shimcache_file(path)
    if suffix == ".pf":
        return [parse_prefetch(path)]
    if suffix == ".lnk":
        return [parse_lnk(path)]
    if suffix == ".evtx":
        return parse_evtx_file(path)
    if name in _HIVE_NAMES or suffix in (".dat", ".hive", ".hve"):
        return _parse_hive_combined(path)
    if suffix in (".sqlite", ".db") or path.name == "History":
        tables = _sqlite_tables(path)
        if "Activity" in tables:
            return parse_activities_cache(path)
        return parse_browser_history(path)

    # Last resort: sniff magic bytes for extension-less evidence files.
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"{path.name}: cannot read file ({exc})") from exc
    head = data[:8]
    if head[:4] == b"MAM\x04" or head[4:8] == b"SCCA":
        return [parse_prefetch(path)]
    if head[:4] == b"\x4c\x00\x00\x00":
        return [parse_lnk(path)]
    if head[:7] == b"ElfFile":
        return parse_evtx_file(path)
    if head[:4] == b"regf":
        return _parse_hive_combined(path)
    if head == _CFB_HEADER:
        return parse_automatic_destinations(path)
    if head[:4] == b"FILE":
        return parse_mft_file(path)
    if _sqlite_tables(path):
        tables = _sqlite_tables(path)
        if "Activity" in tables:
            return parse_activities_cache(path)
        if "urls" in tables:
            return parse_browser_history(path)
    if b"10ts" in data[:512] or b"00ts" in data[:512]:
        return parse_shimcache_file(path)
    raise ValueError(f"{path.name}: unrecognised artifact type")
