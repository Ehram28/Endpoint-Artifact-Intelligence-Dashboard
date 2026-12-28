"""ShellBags parser (BagMRU folder-browsing history).

Explorer records every folder the user browses in the BagMRU tree:
``Software\\Microsoft\\Windows\\Shell\\BagMRU`` in NTUSER.DAT and
``Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU`` in
USRCLASS.DAT. Each key holds numbered values containing *shell items*
(binary path segments: root-folder GUIDs, drives, file entries) and
numbered subkeys for child folders, so walking the tree reconstructs
the browsed folder paths. Key last-write times approximate when the
folder was last browsed.

Scope is honest: root-GUID, drive and file-entry shell items (the
common cases) are decoded; unknown item types degrade to a partial
path noted in the record details instead of failing.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..common import drive_letter, suspicious_path_reason
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries

_BAGMRU_KEYS = (
    r"Software\Microsoft\Windows\Shell\BagMRU",
    r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
)
_MAX_RECORDS = 500
_MAX_DEPTH = 32

_ROOT_GUID_NAMES = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "This PC",
    "b4bfcc3a-db2c-424c-b337-39cdb65743b8": "Desktop",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
    "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "d3162b92-9365-467a-956b-92703aca08af": "Pictures",
}


class ShellBagsError(ValueError):
    """Raised when a file is not a parseable hive for ShellBags."""


def _format_guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw[:16])) if len(raw) >= 16 else ""


def _long_name_from_extension(data: bytes, primary_name: str) -> str | None:
    """Find the UTF-16 long name in a file-entry extension block.

    The extension block (signature 0xBEEF0004) layout shifts between
    shell versions, so scan for printable UTF-16 strings after the
    signature and take the longest plausible folder name.
    """
    marker = data.find(struct.pack("<I", 0xBEEF0004))
    if marker == -1:
        return None
    region = data[marker + 4:]
    candidates: list[str] = []
    current: list[str] = []
    for offset in range(0, len(region) - 1, 2):
        code = struct.unpack_from("<H", region, offset)[0]
        if 0x20 <= code < 0x7F and chr(code) not in '\\/:*?"<>|':
            current.append(chr(code))
        else:
            if len(current) >= 2:
                candidates.append("".join(current))
            current = []
    if len(current) >= 2:
        candidates.append("".join(current))
    usable = [c for c in candidates if c.lower() != primary_name.lower()]
    return max(usable, key=len) if usable else None


def parse_shell_item(data: bytes) -> tuple[str | None, str]:
    """Decode one shell item -> (path segment or None, item kind)."""
    if len(data) < 3:
        return None, "empty"
    item_type = data[2]
    if item_type == 0x1F and len(data) >= 20:  # root folder GUID
        guid = _format_guid(data[4:20])
        return _ROOT_GUID_NAMES.get(guid, "{" + guid.upper() + "}"), "root"
    if item_type == 0x2F:  # drive
        name = data[3:].split(b"\x00")[0].decode("ascii", "ignore").strip()
        return (name or None), "drive"
    if item_type in (0x31, 0x32) and len(data) >= 15:  # file entry
        primary = data[14:].split(b"\x00")[0].decode("ascii", "ignore")
        long_name = _long_name_from_extension(data, primary)
        # Prefer the long name when the primary is an 8.3 truncation.
        if long_name and ("~" in primary or len(long_name) > len(primary)):
            return long_name, "folder" if item_type == 0x31 else "file"
        return (primary or None), "folder" if item_type == 0x31 else "file"
    return None, f"unknown-0x{item_type:02x}"


def _join_segments(segments: list[str]) -> str:
    path = ""
    for segment in segments:
        if drive_letter(segment) and segment.rstrip("\\").endswith(":"):
            path = segment if segment.endswith("\\") else segment + "\\"
        elif not path:
            path = segment
        elif path.endswith("\\"):
            path += segment
        else:
            path += "\\" + segment
    return path


def _apply_shellbags_flags(record: ArtifactRecord) -> None:
    folder = str(record.details.get("folder_path") or "")
    letter = drive_letter(folder)
    if letter and letter != "C":
        record.add_flag(
            f"Folder browsed on drive {letter}: (not the system drive) — "
            "possible removable-media activity"
        )
    reason = suspicious_path_reason(folder + "\\")
    if reason:
        record.add_flag(f"Browsed folder is in a suspicious location. {reason}")


def _shellbags_record(
    timestamp: datetime,
    folder_path: str,
    source_file: str,
    segments: list[str] | None = None,
    partial: bool = False,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    details: dict = {
        "folder_path": folder_path,
        "drive_letter": drive_letter(folder_path),
        "path_segments": segments,
        "partial_path": partial,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="shellbags",
        timestamp=timestamp,
        title=f"ShellBags: {folder_path}",
        details=details,
        source_file=source_file,
    )
    _apply_shellbags_flags(record)
    return record


def _key_timestamp(key) -> datetime | None:
    try:
        ts = key.timestamp()
    except Exception:
        return None
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _walk_bagmru(key, segments: list[str], partial: bool, depth: int,
                 source_file: str, records: list[ArtifactRecord]) -> None:
    if depth > _MAX_DEPTH or len(records) >= _MAX_RECORDS:
        return
    values = {}
    for value in key.values():
        if value.name().isdigit():
            values[value.name()] = value
    subkeys = {sub.name(): sub for sub in key.subkeys() if sub.name().isdigit()}
    for index in sorted(set(values) | set(subkeys), key=int):
        child_segments = segments
        child_partial = partial
        value = values.get(index)
        if value is not None and value.raw_data():
            segment, _kind = parse_shell_item(value.raw_data())
            if segment:
                child_segments = segments + [segment]
            else:
                child_partial = True
        subkey = subkeys.get(index)
        timestamp_key = subkey if subkey is not None else key
        if child_segments:
            records.append(
                _shellbags_record(
                    timestamp=_key_timestamp(timestamp_key)
                    or datetime.now(timezone.utc),
                    folder_path=_join_segments(child_segments),
                    source_file=source_file,
                    segments=child_segments,
                    partial=child_partial,
                )
            )
        if subkey is not None:
            _walk_bagmru(
                subkey, child_segments, child_partial, depth + 1,
                source_file, records,
            )


def parse_shellbags_hive(path: str | Path) -> list[ArtifactRecord]:
    """Extract ShellBags records from NTUSER.DAT / USRCLASS.DAT."""
    path = Path(path)
    if path.read_bytes()[:4] != b"regf":
        raise ShellBagsError(f"{path.name}: not a registry hive (missing regf)")
    try:
        from Registry import Registry
    except ImportError as exc:  # pragma: no cover - dependency present
        raise ShellBagsError("python-registry is not installed") from exc
    try:
        hive = Registry.Registry(str(path))
    except Exception as exc:
        raise ShellBagsError(f"{path.name}: could not open hive ({exc})") from exc

    records: list[ArtifactRecord] = []
    for key_path in _BAGMRU_KEYS:
        try:
            root = hive.open(key_path)
        except Exception:
            continue
        _walk_bagmru(root, [], False, 0, str(path), records)
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_shellbags_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse ShellBags entries from JSON: objects with timestamp and
    folder_path, optional partial_path.
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, ShellBagsError):
        timestamp = entry_timestamp(entry)
        folder_path = entry.get("folder_path")
        if timestamp is None or not folder_path:
            continue
        records.append(
            _shellbags_record(
                timestamp=timestamp,
                folder_path=str(folder_path),
                source_file=str(path),
                partial=bool(entry.get("partial_path")),
            )
        )
    return records
