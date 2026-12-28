"""ShimCache (AppCompatCache) parser.

The Application Compatibility Cache lives in the SYSTEM hive at
``ControlSet00X\\Control\\Session Manager\\AppCompatCache`` (value
``AppCompatCache``, REG_BINARY) and records executables Windows has
seen, most-recent first. This parser reads that value from a hive or
accepts a raw exported blob.

Windows 8/8.1/10 entry format (signatures ``00ts`` / ``10ts``), after a
128-byte header: signature, unknown uint32, entry size uint32, path
size uint16 (bytes), UTF-16LE path, last-modified FILETIME, data size
uint32, then a data section whose first uint32 carries flags — bit
``0x2`` is the documented "executed" flag for the 00ts/10ts formats.
Paths may be NT device paths (``\\??\\C:\\...``) or use
``\\SystemRoot\\``; both are normalised, with the raw path preserved.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import filetime_to_datetime, suspicious_path_reason
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries

_SIGNATURES = (b"10ts", b"00ts")
_EXECUTED_FLAG = 0x2
_MAX_ENTRIES = 1024  # the real cache holds at most ~1024 entries


class ShimCacheError(ValueError):
    """Raised when data is not a parseable AppCompatCache blob."""


def _normalise_path(raw_path: str) -> str:
    path = raw_path.strip()
    if path.startswith("\\??\\"):
        path = path[4:]
    if path.lower().startswith("\\systemroot\\"):
        path = "C:\\Windows\\" + path[len("\\SystemRoot\\"):]
    return path


def _apply_shimcache_flags(record: ArtifactRecord) -> None:
    path = str(record.details.get("executable_path") or "")
    reason = suspicious_path_reason(path)
    if reason:
        record.add_flag(f"ShimCache entry is in a suspicious location. {reason}")
        if record.details.get("executed"):
            record.add_flag(
                "ShimCache execution flag is set for a binary in a "
                "user-writable location — it ran from there"
            )


def _shimcache_record(
    timestamp: datetime,
    executable_path: str,
    executed: bool | None,
    source_file: str,
    raw_path: str | None = None,
    cache_position: int | None = None,
    data_size: int | None = None,
) -> ArtifactRecord:
    name = executable_path.rsplit("\\", 1)[-1] or executable_path
    record = ArtifactRecord(
        source_type="shimcache",
        timestamp=timestamp,
        title=f"ShimCache: {name}",
        details={
            "executable_path": executable_path,
            "raw_path": raw_path or executable_path,
            "executed": executed,
            "last_modified": timestamp.isoformat(),
            "cache_position": cache_position,
            "data_size": data_size,
        },
        source_file=source_file,
    )
    _apply_shimcache_flags(record)
    return record


def parse_shimcache_blob(
    data: bytes,
    source_file: str,
    fallback_timestamp: datetime | None = None,
) -> list[ArtifactRecord]:
    """Parse a raw AppCompatCache blob (Windows 8/8.1/10, 00ts/10ts)."""
    # Entries start after a 128-byte header on Win8+; scan a small
    # window instead of assuming, so exported blobs still parse.
    start = -1
    for signature in _SIGNATURES:
        found = data.find(signature, 0, 512)
        if found != -1 and (start == -1 or found < start):
            start = found
    if start == -1:
        raise ShimCacheError(
            "no AppCompatCache entries found (expected 00ts/10ts signatures; "
            "Windows 7 and earlier formats are not supported)"
        )

    records: list[ArtifactRecord] = []
    pos = start
    while pos + 14 <= len(data) and len(records) < _MAX_ENTRIES:
        if data[pos:pos + 4] not in _SIGNATURES:
            break
        entry_size = struct.unpack_from("<I", data, pos + 8)[0]
        path_size = struct.unpack_from("<H", data, pos + 12)[0]
        path_start = pos + 14
        path_end = path_start + path_size
        if path_size == 0 or path_size > 4096 or path_end + 12 > len(data):
            break
        raw_path = data[path_start:path_end].decode("utf-16-le", "ignore")
        raw_path = raw_path.split("\x00")[0]
        last_modified = filetime_to_datetime(
            struct.unpack_from("<Q", data, path_end)[0]
        )
        data_size = struct.unpack_from("<I", data, path_end + 8)[0]
        data_start = path_end + 12
        if data_size > 65536 or data_start + data_size > len(data):
            break
        executed: bool | None = None
        if data_size >= 4:
            flags = struct.unpack_from("<I", data, data_start)[0]
            executed = bool(flags & _EXECUTED_FLAG)
        computed_end = data_start + data_size
        # entry_size counts the bytes after the size field in some
        # references and the whole entry in others; trust whichever
        # lands on the next signature (or exactly at the computed end).
        candidates = [computed_end, pos + entry_size, pos + 12 + entry_size]
        next_pos = computed_end
        for candidate in candidates:
            if candidate >= computed_end and (
                candidate >= len(data)
                or data[candidate:candidate + 4] in _SIGNATURES
            ):
                next_pos = candidate
                break
        if raw_path:
            records.append(
                _shimcache_record(
                    timestamp=last_modified
                    or fallback_timestamp
                    or datetime.now(timezone.utc),
                    executable_path=_normalise_path(raw_path),
                    executed=executed,
                    source_file=source_file,
                    raw_path=raw_path,
                    cache_position=len(records),
                    data_size=data_size,
                )
            )
        if next_pos <= pos:
            break
        pos = next_pos
    if not records:
        raise ShimCacheError("AppCompatCache blob contained no parseable entries")
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_shimcache_hive(path: str | Path) -> list[ArtifactRecord]:
    """Extract ShimCache entries from a SYSTEM hive (empty if absent)."""
    path = Path(path)
    if path.read_bytes()[:4] != b"regf":
        return []
    try:
        from Registry import Registry
    except ImportError as exc:  # pragma: no cover - dependency present
        raise ShimCacheError("python-registry is not installed") from exc
    try:
        hive = Registry.Registry(str(path))
    except Exception:
        return []

    current = 1
    try:
        current = int(hive.open("Select").value("Current").value())
    except Exception:
        pass
    for control_set in dict.fromkeys((current, 1, 2)):
        key_path = (
            f"ControlSet{control_set:03d}\\Control\\Session Manager\\AppCompatCache"
        )
        try:
            value = hive.open(key_path).value("AppCompatCache")
            blob = value.raw_data()
        except Exception:
            continue
        if blob:
            return parse_shimcache_blob(
                blob,
                source_file=str(path),
                fallback_timestamp=datetime.fromtimestamp(
                    path.stat().st_mtime, tz=timezone.utc
                ),
            )
    return []


def parse_shimcache_file(path: str | Path) -> list[ArtifactRecord]:
    """Parse a raw AppCompatCache blob file (or a SYSTEM hive)."""
    path = Path(path)
    data = path.read_bytes()
    if data[:4] == b"regf":
        records = parse_shimcache_hive(path)
        if not records:
            raise ShimCacheError(
                f"{path.name}: hive has no AppCompatCache value"
            )
        return records
    try:
        return parse_shimcache_blob(
            data,
            source_file=str(path),
            fallback_timestamp=datetime.fromtimestamp(
                path.stat().st_mtime, tz=timezone.utc
            ),
        )
    except ShimCacheError as exc:
        raise ShimCacheError(f"{path.name}: {exc}") from exc


def parse_shimcache_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse ShimCache entries from JSON: objects with timestamp
    (last-modified time, ISO-8601), executable_path, and optional
    executed (bool) and cache_position.
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, ShimCacheError):
        timestamp = entry_timestamp(entry)
        executable_path = entry.get("executable_path")
        if timestamp is None or not executable_path:
            continue
        records.append(
            _shimcache_record(
                timestamp=timestamp,
                executable_path=_normalise_path(str(executable_path)),
                executed=entry.get("executed"),
                source_file=str(path),
                raw_path=str(executable_path),
                cache_position=entry.get("cache_position"),
            )
        )
    return records
