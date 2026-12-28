"""NTFS ``$MFT`` parser.

The Master File Table holds one FILE record per file/folder. Each
record carries ``$STANDARD_INFORMATION`` timestamps (user-modifiable)
and ``$FILE_NAME`` timestamps (kernel-maintained), which makes their
comparison a classic timestomping check:

- ``$SI`` creation significantly *earlier* than ``$FN`` creation means
  the creation time was backdated (at real creation both are equal;
  only the kernel writes ``$FN``).
- ``$SI`` creation with exactly zero sub-second precision while
  ``$FN`` has sub-second precision suggests a tool set the time.

Update Sequence Array (fixup) is validated per record; records that
fail are skipped and counted, never fatal. Full paths are rebuilt by
walking parent references (drive letter is unknown from $MFT alone,
so paths are volume-relative). At most ``MAX_RECORDS`` records are
emitted; the cap is noted in the README.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..common import (
    filetime_to_datetime,
    is_executable_path,
    parse_iso_timestamp,
    suspicious_path_reason,
)
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries

MAX_RECORDS = 5000
_TIMESTOMP_THRESHOLD = timedelta(hours=1)
_ATTR_STANDARD_INFORMATION = 0x10
_ATTR_FILE_NAME = 0x30
_ATTR_DATA = 0x80
_ATTR_END = 0xFFFFFFFF


class MftError(ValueError):
    """Raised when a file is not a parseable $MFT."""


def _apply_mft_flags(record: ArtifactRecord) -> None:
    details = record.details
    path = str(details.get("full_path") or details.get("file_name") or "")
    si_creation = parse_iso_timestamp(details.get("si_creation"))
    fn_creation = parse_iso_timestamp(details.get("fn_creation"))
    if si_creation and fn_creation and fn_creation - si_creation > _TIMESTOMP_THRESHOLD:
        record.add_flag(
            "Possible timestomping: $STANDARD_INFORMATION creation "
            f"({si_creation:%Y-%m-%d %H:%M} UTC) is well before "
            f"$FILE_NAME creation ({fn_creation:%Y-%m-%d %H:%M} UTC) — "
            "the displayed creation time was likely backdated"
        )
    si_raw = details.get("si_creation_filetime")
    fn_raw = details.get("fn_creation_filetime")
    if (
        isinstance(si_raw, int)
        and isinstance(fn_raw, int)
        and si_raw % 10_000_000 == 0
        and fn_raw % 10_000_000 != 0
    ):
        record.add_flag(
            "Possible timestomping: $STANDARD_INFORMATION creation has "
            "zero sub-second precision while $FILE_NAME does not — "
            "typical of a timestamp-setting tool"
        )
    if is_executable_path(path):
        reason = suspicious_path_reason(path)
        if reason:
            record.add_flag(
                f"Executable/script in a suspicious location. {reason}"
            )
        if details.get("in_use") is False:
            record.add_flag(
                "Deleted executable/script still present in the $MFT "
                "(record not in use)"
            )


def _mft_record(
    timestamp: datetime,
    file_name: str,
    source_file: str,
    full_path: str | None = None,
    record_number: int | None = None,
    parent_reference: int | None = None,
    file_size: int | None = None,
    in_use: bool | None = None,
    is_directory: bool | None = None,
    si_creation: datetime | None = None,
    fn_creation: datetime | None = None,
    si_creation_filetime: int | None = None,
    fn_creation_filetime: int | None = None,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    details: dict = {
        "file_name": file_name,
        "full_path": full_path,
        "record_number": record_number,
        "parent_reference": parent_reference,
        "file_size": file_size,
        "in_use": in_use,
        "is_directory": is_directory,
        "si_creation": si_creation.isoformat() if si_creation else None,
        "fn_creation": fn_creation.isoformat() if fn_creation else None,
        "si_creation_filetime": si_creation_filetime,
        "fn_creation_filetime": fn_creation_filetime,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="mft",
        timestamp=timestamp,
        title=f"$MFT: {full_path or file_name}",
        details=details,
        source_file=source_file,
    )
    _apply_mft_flags(record)
    return record


def _apply_fixup(record: bytes) -> bytes | None:
    """Validate + apply the Update Sequence Array; None if corrupt."""
    if len(record) < 8:
        return None
    usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
    if usa_count < 1 or usa_offset + usa_count * 2 > len(record):
        return None
    usn = record[usa_offset:usa_offset + 2]
    fixed = bytearray(record)
    for sector in range(usa_count - 1):
        trailer_at = (sector + 1) * 512 - 2
        if trailer_at + 2 > len(record):
            return None
        if record[trailer_at:trailer_at + 2] != usn:
            return None
        replacement = record[
            usa_offset + 2 + sector * 2: usa_offset + 4 + sector * 2
        ]
        fixed[trailer_at:trailer_at + 2] = replacement
    return bytes(fixed)


def _parse_record(raw: bytes, index: int) -> dict | None:
    """Parse one FILE record into a plain dict (None if unusable)."""
    if len(raw) < 48 or raw[:4] != b"FILE":
        return None
    fixed = _apply_fixup(raw)
    if fixed is None:
        return {"fixup_failed": True, "index": index}
    first_attr_offset = struct.unpack_from("<H", fixed, 20)[0]
    flags = struct.unpack_from("<H", fixed, 22)[0]
    record_number = struct.unpack_from("<I", fixed, 44)[0] or index
    parsed: dict = {
        "index": index,
        "record_number": record_number,
        "in_use": bool(flags & 0x1),
        "is_directory": bool(flags & 0x2),
        "file_name": None,
        "parent_reference": None,
        "file_size": None,
        "si_creation_filetime": None,
        "fn_creation_filetime": None,
        "si_modified": None,
        "fn_namespace": None,
    }
    pos = first_attr_offset
    while pos + 16 <= len(fixed):
        attr_type, attr_length = struct.unpack_from("<II", fixed, pos)
        if attr_type == _ATTR_END or attr_length < 16:
            break
        if pos + attr_length > len(fixed):
            break
        non_resident = fixed[pos + 8]
        name_length = fixed[pos + 9]
        attr = fixed[pos:pos + attr_length]
        if not non_resident:
            value_length = struct.unpack_from("<I", attr, 16)[0]
            value_offset = struct.unpack_from("<H", attr, 20)[0]
            value = attr[value_offset:value_offset + value_length]
        else:
            value = b""
        if attr_type == _ATTR_STANDARD_INFORMATION and len(value) >= 32:
            parsed["si_creation_filetime"] = struct.unpack_from("<Q", value, 0)[0]
            modified = filetime_to_datetime(
                struct.unpack_from("<Q", value, 8)[0]
            )
            parsed["si_modified"] = modified.isoformat() if modified else None
        elif attr_type == _ATTR_FILE_NAME and len(value) >= 66:
            parent_reference = int.from_bytes(value[0:6], "little")
            name_chars = value[64]
            namespace = value[65]
            name = value[66:66 + name_chars * 2].decode("utf-16-le", "ignore")
            # Prefer Win32/POSIX names over DOS 8.3 aliases.
            if parsed["file_name"] is None or (
                parsed["fn_namespace"] == 2 and namespace != 2
            ):
                parsed["file_name"] = name
                parsed["parent_reference"] = parent_reference
                parsed["fn_creation_filetime"] = struct.unpack_from(
                    "<Q", value, 8
                )[0]
                parsed["fn_namespace"] = namespace
                real_size = struct.unpack_from("<Q", value, 48)[0]
                if parsed["file_size"] is None:
                    parsed["file_size"] = real_size
        elif attr_type == _ATTR_DATA and name_length == 0:
            if non_resident and len(attr) >= 56:
                parsed["file_size"] = struct.unpack_from("<Q", attr, 48)[0]
            elif not non_resident:
                parsed["file_size"] = struct.unpack_from("<I", attr, 16)[0]
        pos += attr_length
    return parsed


def _resolve_path(parsed: dict, by_number: dict[int, dict]) -> str | None:
    if not parsed.get("file_name"):
        return None
    parts = [parsed["file_name"]]
    seen = {parsed["record_number"]}
    parent = parsed.get("parent_reference")
    while parent and parent not in seen and len(parts) < 64:
        seen.add(parent)
        parent_record = by_number.get(parent)
        if parent_record is None or not parent_record.get("file_name"):
            parts.append("?")
            break
        if parent == 5:  # volume root
            break
        parts.append(parent_record["file_name"])
        parent = parent_record.get("parent_reference")
    return "\\" + "\\".join(reversed(parts))


def parse_mft_file(path: str | Path) -> list[ArtifactRecord]:
    """Parse an $MFT file (sequence of 1024-byte FILE records)."""
    path = Path(path)
    data = path.read_bytes()
    if len(data) < 1024 or data[:4] != b"FILE":
        raise MftError(f"{path.name}: not an $MFT (missing FILE record magic)")
    record_size = 1024
    if len(data) >= 4096 and data[1024:1028] != b"FILE" and data[4096:4100] == b"FILE":
        record_size = 4096

    parsed_records: list[dict] = []
    fixup_failures = 0
    for index in range(len(data) // record_size):
        raw = data[index * record_size:(index + 1) * record_size]
        if raw[:4] != b"FILE":
            continue
        parsed = _parse_record(raw, index)
        if parsed is None:
            continue
        if parsed.get("fixup_failed"):
            fixup_failures += 1
            continue
        if parsed.get("file_name"):
            parsed_records.append(parsed)

    by_number = {p["record_number"]: p for p in parsed_records}
    records: list[ArtifactRecord] = []
    for parsed in parsed_records[:MAX_RECORDS]:
        si_creation = filetime_to_datetime(parsed["si_creation_filetime"] or 0)
        fn_creation = filetime_to_datetime(parsed["fn_creation_filetime"] or 0)
        # Primary event time is $FN creation: the kernel-maintained
        # timestamp a timestomping tool cannot rewrite.
        timestamp = fn_creation or si_creation
        if timestamp is None:
            continue
        records.append(
            _mft_record(
                timestamp=timestamp,
                file_name=parsed["file_name"],
                source_file=str(path),
                full_path=_resolve_path(parsed, by_number),
                record_number=parsed["record_number"],
                parent_reference=parsed["parent_reference"],
                file_size=parsed["file_size"],
                in_use=parsed["in_use"],
                is_directory=parsed["is_directory"],
                si_creation=si_creation,
                fn_creation=fn_creation,
                si_creation_filetime=parsed["si_creation_filetime"],
                fn_creation_filetime=parsed["fn_creation_filetime"],
                extra_details={
                    "si_modified": parsed["si_modified"],
                    "fixup_failures_in_file": fixup_failures,
                    "records_capped": len(parsed_records) > MAX_RECORDS,
                },
            )
        )
    if not records:
        raise MftError(f"{path.name}: no parseable FILE records found")
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_mft_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse $MFT entries from JSON: objects with timestamp ($FN
    creation), file_name, record_number, and optional full_path,
    parent_reference, file_size, in_use, is_directory, si_creation,
    fn_creation (ISO-8601).
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, MftError):
        timestamp = entry_timestamp(entry)
        file_name = entry.get("file_name")
        if timestamp is None or not file_name:
            continue
        si_creation = parse_iso_timestamp(entry.get("si_creation"))
        fn_creation = parse_iso_timestamp(entry.get("fn_creation")) or timestamp
        records.append(
            _mft_record(
                timestamp=timestamp,
                file_name=str(file_name),
                source_file=str(path),
                full_path=entry.get("full_path"),
                record_number=entry.get("record_number"),
                parent_reference=entry.get("parent_reference"),
                file_size=entry.get("file_size"),
                in_use=entry.get("in_use"),
                is_directory=entry.get("is_directory"),
                si_creation=si_creation,
                fn_creation=fn_creation,
                si_creation_filetime=entry.get("si_creation_filetime"),
                fn_creation_filetime=entry.get("fn_creation_filetime"),
            )
        )
    return records
