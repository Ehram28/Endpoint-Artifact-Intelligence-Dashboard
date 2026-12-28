"""Recycle Bin ``$I`` file parser.

When a file is deleted to the Recycle Bin, Windows writes a pair of
files under ``C:\\$Recycle.Bin\\<SID>\\``: ``$Rxxxxxx`` (the content)
and ``$Ixxxxxx`` (metadata). The ``$I`` format:

- **Version 1** (Vista–8.1): uint64 version, uint64 original size,
  FILETIME deletion time, then the original path as UTF-16LE in a
  fixed 260-character field (544 bytes total).
- **Version 2** (Windows 10+): same header, then a uint32 path length
  in characters (including the null terminator) and the UTF-16LE path.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import (
    filetime_to_datetime,
    is_archive_path,
    is_executable_path,
    suspicious_path_reason,
)
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries


class RecycleBinError(ValueError):
    """Raised when a file is not a parseable $I metadata file."""


def _apply_recyclebin_flags(record: ArtifactRecord) -> None:
    original = str(record.details.get("original_path") or "")
    name = original.rsplit("\\", 1)[-1]
    if is_executable_path(original):
        record.add_flag(
            f"Deleted executable/script ({name}) found in the Recycle Bin — "
            "possible cleanup after execution"
        )
    lowered = original.lower()
    if is_archive_path(original) and (
        "\\documents\\" in lowered or "\\desktop\\" in lowered
    ):
        record.add_flag(
            f"Archive deleted from a user documents folder ({name}) — "
            "possible staging cleanup after exfiltration"
        )
    reason = suspicious_path_reason(original)
    if reason:
        record.add_flag(f"Deleted file came from a suspicious location. {reason}")


def _recyclebin_record(
    timestamp: datetime,
    original_path: str,
    file_size: int | None,
    source_file: str,
    format_version: int | None = None,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    name = original_path.rsplit("\\", 1)[-1] or original_path
    details: dict = {
        "original_path": original_path,
        "file_name": name,
        "file_size": file_size,
        "deleted_at": timestamp.isoformat(),
        "format_version": format_version,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="recyclebin",
        timestamp=timestamp,
        title=f"Deleted: {name}",
        details=details,
        source_file=source_file,
    )
    _apply_recyclebin_flags(record)
    return record


def parse_recyclebin_i(path: str | Path) -> ArtifactRecord:
    """Parse one Recycle Bin ``$I`` metadata file."""
    path = Path(path)
    data = path.read_bytes()
    if len(data) < 24:
        raise RecycleBinError(f"{path.name}: too small to be a $I file")
    version, file_size, deleted_filetime = struct.unpack_from("<QQQ", data, 0)
    if version not in (1, 2):
        raise RecycleBinError(
            f"{path.name}: unsupported $I version {version} (expected 1 or 2)"
        )
    if version == 1:
        raw_path = data[24:24 + 520]
        original_path = raw_path.decode("utf-16-le", "ignore").split("\x00")[0]
    else:
        if len(data) < 28:
            raise RecycleBinError(f"{path.name}: truncated version-2 $I file")
        path_chars = struct.unpack_from("<I", data, 24)[0]
        if path_chars > 32768 or 28 + path_chars * 2 > len(data) + 2:
            raise RecycleBinError(f"{path.name}: implausible $I path length")
        raw_path = data[28:28 + path_chars * 2]
        original_path = raw_path.decode("utf-16-le", "ignore").split("\x00")[0]
    if not original_path:
        raise RecycleBinError(f"{path.name}: $I file contains no original path")

    deleted_at = filetime_to_datetime(deleted_filetime) or datetime.fromtimestamp(
        path.stat().st_mtime, tz=timezone.utc
    )
    # The paired content file replaces the $I prefix with $R.
    paired = "$R" + path.name[2:] if path.name[:2].lower() == "$i" else None
    return _recyclebin_record(
        timestamp=deleted_at,
        original_path=original_path,
        file_size=file_size,
        source_file=str(path),
        format_version=version,
        extra_details={"paired_content_file": paired},
    )


def parse_recyclebin_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse Recycle Bin entries from JSON: objects with timestamp
    (deletion time, ISO-8601), original_path, and optional file_size
    and format_version.
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, RecycleBinError):
        timestamp = entry_timestamp(entry)
        original_path = entry.get("original_path")
        if timestamp is None or not original_path:
            continue
        records.append(
            _recyclebin_record(
                timestamp=timestamp,
                original_path=str(original_path),
                file_size=entry.get("file_size"),
                source_file=str(path),
                format_version=entry.get("format_version"),
            )
        )
    return records
