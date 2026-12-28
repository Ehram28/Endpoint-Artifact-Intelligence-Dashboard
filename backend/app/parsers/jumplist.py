"""Windows Jump List parser — automatic + custom destinations.

Automatic destinations (``*.automaticDestinations-ms``) are OLE/CFB
compound files holding one hex-named LNK stream per recent item plus a
``DestList`` index stream (hostname, entry number, last-modification
FILETIME, pin status, target path). Custom destinations
(``*.customDestinations-ms``) are concatenated LNK entries terminated
by ``0xBABFFBAB`` footers. A JSON import format carries the same fields
for sample data.
"""

from __future__ import annotations

import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import filetime_to_datetime, suspicious_path_reason
from ..models import ArtifactRecord
from .lnk import LnkError, parse_lnk_bytes

# Well-known Jump List AppIDs (filename hash -> application). Only
# entries verified against public forensic references are listed;
# unknown AppIDs are reported as-is.
APP_ID_NAMES = {
    "1b4dd67f29cb1962": "Windows Explorer",
}

_STREAM_NAME = re.compile(r"^[1-9a-f][0-9a-f]*$")
_CUSTOM_FOOTER = struct.pack("<I", 0xBABFFBAB)
_LNK_SIGNATURE = bytes.fromhex("4c0000000114020000000000c000000000000046")


class JumpListError(ValueError):
    """Raised when a file is not a parseable Jump List."""


def app_id_from_filename(path: Path) -> str | None:
    """Extract the AppID hash from a Jump List filename, if present."""
    stem = path.name.split(".")[0].strip().lower()
    return stem if re.fullmatch(r"[0-9a-f]{16}", stem) else None


def _apply_jumplist_flags(record: ArtifactRecord) -> None:
    target = record.details.get("target_path")
    reason = suspicious_path_reason(target)
    if reason:
        record.add_flag(f"Jump List target is in a suspicious location. {reason}")
    if record.details.get("drive_type_id") == 2 or (
        str(record.details.get("drive_type", "")).lower() == "removable"
    ):
        record.add_flag(
            "Jump List target is on removable media (possible USB device activity)"
        )


def _jumplist_record(
    timestamp: datetime,
    target_path: str | None,
    source_file: str,
    app_id: str | None = None,
    app_name: str | None = None,
    pinned: bool | None = None,
    hostname: str | None = None,
    entry_number: int | None = None,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    details: dict = {
        "target_path": target_path,
        "app_id": app_id,
        "app_name": app_name or APP_ID_NAMES.get(app_id or ""),
        "pinned": pinned,
        "hostname": hostname,
        "entry_number": entry_number,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="jumplist",
        timestamp=timestamp,
        title=f"Jump List → {target_path or 'unknown target'}",
        details=details,
        source_file=source_file,
    )
    _apply_jumplist_flags(record)
    return record


def _parse_destlist(raw: bytes) -> dict[int, dict]:
    """Parse the DestList index stream into {entry_number: metadata}.

    Entry layout (libyal dtformats): hostname at +72, entry number at
    +88, last-modification FILETIME at +100, pin status at +108
    (0xFFFFFFFF = unpinned). Version 1 stores the path length at +112
    and path at +114; version 2+ inserts 16 bytes before the path
    length (+128/+130) and appends a 4-byte trailer after the path.
    """
    entries: dict[int, dict] = {}
    if len(raw) < 32:
        return entries
    version, count = struct.unpack_from("<II", raw, 0)
    pos = 32
    for _ in range(count):
        if pos + 114 > len(raw):
            break
        hostname = (
            raw[pos + 72 : pos + 88].split(b"\x00")[0].decode("ascii", "ignore")
        )
        entry_number = struct.unpack_from("<I", raw, pos + 88)[0]
        modified = filetime_to_datetime(struct.unpack_from("<Q", raw, pos + 100)[0])
        pin_status = struct.unpack_from("<i", raw, pos + 108)[0]
        if version == 1:
            path_len_offset, path_offset, trailer = pos + 112, pos + 114, 0
        else:
            path_len_offset, path_offset, trailer = pos + 128, pos + 130, 4
        if path_len_offset + 2 > len(raw):
            break
        path_chars = struct.unpack_from("<H", raw, path_len_offset)[0]
        if path_chars > 4096 or path_offset + path_chars * 2 > len(raw):
            break
        dest_path = raw[path_offset : path_offset + path_chars * 2].decode(
            "utf-16-le", "ignore"
        )
        entries[entry_number] = {
            "hostname": hostname or None,
            "last_modified": modified,
            "pinned": pin_status != -1,
            "destlist_path": dest_path or None,
        }
        pos = path_offset + path_chars * 2 + trailer
    return entries


def parse_automatic_destinations(path: str | Path) -> list[ArtifactRecord]:
    """Parse an ``*.automaticDestinations-ms`` OLE compound file."""
    path = Path(path)
    try:
        import olefile
    except ImportError as exc:  # pragma: no cover - dependency present
        raise JumpListError(
            "olefile is not installed; use the JSON import format instead"
        ) from exc
    if not olefile.isOleFile(str(path)):
        raise JumpListError(f"{path.name}: not an OLE compound file")

    app_id = app_id_from_filename(path)
    records: list[ArtifactRecord] = []
    seen_entries: set[int] = set()
    try:
        with olefile.OleFileIO(str(path)) as ole:
            destlist: dict[int, dict] = {}
            if ole.exists("DestList"):
                destlist = _parse_destlist(ole.openstream("DestList").read())
            for entry in ole.listdir(streams=True, storages=False):
                name = entry[-1]
                if not _STREAM_NAME.match(name.lower()):
                    continue
                entry_number = int(name, 16)
                seen_entries.add(entry_number)
                meta = destlist.get(entry_number, {})
                data = ole.openstream(entry).read()
                try:
                    record = parse_lnk_bytes(
                        data,
                        name=f"{path.name} stream {name}",
                        source_file=str(path),
                        source_type="jumplist",
                        fallback_timestamp=meta.get("last_modified"),
                    )
                except LnkError:
                    record = None
                if record is None:
                    if not meta:
                        continue
                    record = _jumplist_record(
                        timestamp=meta.get("last_modified")
                        or datetime.fromtimestamp(
                            path.stat().st_mtime, tz=timezone.utc
                        ),
                        target_path=meta.get("destlist_path"),
                        source_file=str(path),
                        app_id=app_id,
                        pinned=meta.get("pinned"),
                        hostname=meta.get("hostname"),
                        entry_number=entry_number,
                    )
                    records.append(record)
                    continue
                # Enrich the LNK record with DestList + AppID metadata.
                if meta.get("last_modified"):
                    record.timestamp = meta["last_modified"]
                record.title = (
                    f"Jump List → {record.details.get('target_path') or name}"
                )
                record.details.update(
                    {
                        "app_id": app_id,
                        "app_name": APP_ID_NAMES.get(app_id or ""),
                        "pinned": meta.get("pinned"),
                        "hostname": meta.get("hostname"),
                        "entry_number": entry_number,
                        "destlist_path": meta.get("destlist_path"),
                    }
                )
                record.flag_reasons = [
                    reason.replace("Shortcut target", "Jump List target")
                    for reason in record.flag_reasons
                ]
                records.append(record)
            # DestList entries whose LNK stream is gone still evidence
            # the access; emit them from the index alone.
            for entry_number, meta in sorted(destlist.items()):
                if entry_number in seen_entries:
                    continue
                records.append(
                    _jumplist_record(
                        timestamp=meta.get("last_modified")
                        or datetime.fromtimestamp(
                            path.stat().st_mtime, tz=timezone.utc
                        ),
                        target_path=meta.get("destlist_path"),
                        source_file=str(path),
                        app_id=app_id,
                        pinned=meta.get("pinned"),
                        hostname=meta.get("hostname"),
                        entry_number=entry_number,
                        extra_details={"lnk_stream_missing": True},
                    )
                )
    except JumpListError:
        raise
    except Exception as exc:
        raise JumpListError(f"{path.name}: could not read Jump List ({exc})") from exc
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_custom_destinations(path: str | Path) -> list[ArtifactRecord]:
    """Parse an ``*.customDestinations-ms`` file (concatenated LNKs)."""
    path = Path(path)
    data = path.read_bytes()
    app_id = app_id_from_filename(path)
    records: list[ArtifactRecord] = []
    starts = [m.start() for m in re.finditer(re.escape(_LNK_SIGNATURE), data)]
    if not starts:
        raise JumpListError(f"{path.name}: no LNK entries found")
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(data)
        blob = data[start:end]
        footer_at = blob.rfind(_CUSTOM_FOOTER)
        if footer_at > 0:
            blob = blob[:footer_at]
        try:
            record = parse_lnk_bytes(
                blob,
                name=f"{path.name} entry {index + 1}",
                source_file=str(path),
                source_type="jumplist",
                fallback_timestamp=datetime.fromtimestamp(
                    path.stat().st_mtime, tz=timezone.utc
                ),
            )
        except LnkError:
            continue
        record.title = f"Jump List → {record.details.get('target_path') or 'unknown target'}"
        record.details.update(
            {
                "app_id": app_id,
                "app_name": APP_ID_NAMES.get(app_id or ""),
                "pinned": None,
                "hostname": None,
                "entry_number": index + 1,
                "custom_destinations": True,
            }
        )
        record.flag_reasons = [
            reason.replace("Shortcut target", "Jump List target")
            for reason in record.flag_reasons
        ]
        records.append(record)
    if not records:
        raise JumpListError(f"{path.name}: no parseable LNK entries")
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_jumplist_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse Jump List entries from JSON: a list of objects with keys
    timestamp (ISO-8601), target_path, and optional app_id, app_name,
    pinned, hostname, entry_number, drive_type, volume_label.
    """
    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JumpListError(f"{path.name}: invalid JSON ({exc})") from exc
    if isinstance(payload, dict):
        payload = payload.get("entries", [])
    if not isinstance(payload, list):
        raise JumpListError(f"{path.name}: expected a JSON list of Jump List entries")

    records: list[ArtifactRecord] = []
    for entry in payload:
        if not isinstance(entry, dict) or "timestamp" not in entry:
            continue
        timestamp = datetime.fromisoformat(
            str(entry["timestamp"]).replace("Z", "+00:00")
        )
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        extra = {
            key: entry[key]
            for key in ("drive_type", "drive_type_id", "volume_label", "volume_serial")
            if key in entry
        }
        records.append(
            _jumplist_record(
                timestamp=timestamp,
                target_path=entry.get("target_path"),
                source_file=str(path),
                app_id=entry.get("app_id"),
                app_name=entry.get("app_name"),
                pinned=entry.get("pinned"),
                hostname=entry.get("hostname"),
                entry_number=entry.get("entry_number"),
                extra_details=extra or None,
            )
        )
    return records
