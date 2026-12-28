"""Windows Shortcut (.lnk) parser — pure Python.

Reads the Shell Link header, LinkInfo (target path + volume/drive info)
and StringData. Follows [MS-SHLLINK].
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import filetime_to_datetime, isoformat_utc, suspicious_path_reason
from ..models import ArtifactRecord

_HEADER_SIZE = 0x4C
_CLSID = bytes.fromhex("0114020000000000c000000000000046")

# LinkFlags bits
_HAS_ID_LIST = 0x01
_HAS_LINK_INFO = 0x02
_HAS_NAME = 0x04
_HAS_RELATIVE_PATH = 0x08
_HAS_WORKING_DIR = 0x10
_HAS_ARGUMENTS = 0x20
_HAS_ICON_LOCATION = 0x40
_IS_UNICODE = 0x80

_DRIVE_TYPES = {
    0: "Unknown",
    1: "No root directory",
    2: "Removable",
    3: "Fixed",
    4: "Network",
    5: "CD-ROM",
    6: "RAM disk",
}


class LnkError(ValueError):
    """Raised when a file is not a parseable Shell Link."""


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _cstr(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    if end == -1:
        end = len(data)
    return data[off:end].decode("cp1252", errors="ignore")


def _cstr_wide(data: bytes, off: int) -> str:
    end = off
    while end + 1 < len(data) and data[end : end + 2] != b"\x00\x00":
        end += 2
    return data[off:end].decode("utf-16-le", errors="ignore")


def _parse_link_info(data: bytes, start: int) -> dict:
    """Parse the LinkInfo structure starting at *start*."""
    info: dict = {}
    if start + 0x1C > len(data):
        return info
    header_size = _u32(data, start + 0x04)
    flags = _u32(data, start + 0x08)
    volume_offset = _u32(data, start + 0x0C)
    local_base_offset = _u32(data, start + 0x10)
    suffix_offset = _u32(data, start + 0x18)

    local_base = ""
    suffix = ""
    if header_size >= 0x24 and start + 0x24 <= len(data):
        local_base_unicode_offset = _u32(data, start + 0x1C)
        suffix_unicode_offset = _u32(data, start + 0x20)
        if local_base_unicode_offset:
            local_base = _cstr_wide(data, start + local_base_unicode_offset)
        if suffix_unicode_offset:
            suffix = _cstr_wide(data, start + suffix_unicode_offset)
    if not local_base and local_base_offset:
        local_base = _cstr(data, start + local_base_offset)
    if not suffix and suffix_offset:
        suffix = _cstr(data, start + suffix_offset)

    if local_base and suffix:
        info["target_path"] = (
            local_base if local_base.lower().endswith(suffix.lower())
            else local_base.rstrip("\\") + "\\" + suffix.lstrip("\\")
        )
    else:
        info["target_path"] = local_base or suffix or None

    if flags & 0x01 and volume_offset:
        vol = start + volume_offset
        if vol + 0x10 <= len(data):
            drive_type = _u32(data, vol + 0x04)
            serial = _u32(data, vol + 0x08)
            label_offset = _u32(data, vol + 0x0C)
            if label_offset == 0x14 and vol + 0x18 <= len(data):
                label = _cstr_wide(data, vol + _u32(data, vol + 0x14))
            elif label_offset:
                label = _cstr(data, vol + label_offset)
            else:
                label = ""
            info["drive_type"] = _DRIVE_TYPES.get(drive_type, f"Unknown ({drive_type})")
            info["drive_type_id"] = drive_type
            info["volume_serial"] = f"{serial:08X}"
            info["volume_label"] = label
    return info


def _parse_string_data(data: bytes, start: int, flags: int) -> dict:
    """Parse StringData fields (name, relative path, working dir, ...)."""
    fields = [
        (_HAS_NAME, "description"),
        (_HAS_RELATIVE_PATH, "relative_path"),
        (_HAS_WORKING_DIR, "working_directory"),
        (_HAS_ARGUMENTS, "arguments"),
        (_HAS_ICON_LOCATION, "icon_location"),
    ]
    out: dict = {}
    pos = start
    unicode_strings = bool(flags & _IS_UNICODE)
    for bit, name in fields:
        if not flags & bit:
            continue
        if pos + 2 > len(data):
            break
        char_count = _u16(data, pos)
        pos += 2
        byte_len = char_count * (2 if unicode_strings else 1)
        raw = data[pos : pos + byte_len]
        out[name] = raw.decode(
            "utf-16-le" if unicode_strings else "cp1252", errors="ignore"
        )
        pos += byte_len
    return out


def parse_lnk(path: str | Path) -> ArtifactRecord:
    """Parse one .lnk file into a normalised artifact record."""
    path = Path(path)
    return parse_lnk_bytes(
        path.read_bytes(),
        name=path.name,
        source_file=str(path),
        fallback_timestamp=datetime.fromtimestamp(
            path.stat().st_mtime, tz=timezone.utc
        ),
    )


def parse_lnk_bytes(
    data: bytes,
    name: str,
    source_file: str,
    source_type: str = "lnk",
    fallback_timestamp: datetime | None = None,
) -> ArtifactRecord:
    """Parse Shell Link bytes (also used for Jump List LNK streams)."""
    if len(data) < _HEADER_SIZE:
        raise LnkError(f"{name}: file too small to be a Shell Link")
    if _u32(data, 0x00) != _HEADER_SIZE or data[0x04:0x14] != _CLSID:
        raise LnkError(f"{name}: invalid Shell Link header")

    flags = _u32(data, 0x14)
    creation = filetime_to_datetime(struct.unpack_from("<Q", data, 0x1C)[0])
    access = filetime_to_datetime(struct.unpack_from("<Q", data, 0x24)[0])
    write = filetime_to_datetime(struct.unpack_from("<Q", data, 0x2C)[0])
    target_size = _u32(data, 0x34)

    pos = _HEADER_SIZE
    if flags & _HAS_ID_LIST:
        if pos + 2 > len(data):
            raise LnkError(f"{name}: truncated IDList")
        pos += 2 + _u16(data, pos)

    link_info: dict = {}
    if flags & _HAS_LINK_INFO:
        if pos + 4 > len(data):
            raise LnkError(f"{name}: truncated LinkInfo")
        link_info_size = _u32(data, pos)
        link_info = _parse_link_info(data, pos)
        pos += link_info_size

    string_data = _parse_string_data(data, pos, flags)

    target_path = link_info.get("target_path") or string_data.get("relative_path")
    # Primary time = target access time (closest to the user's action of
    # opening the shortcut); all three target times stay in details.
    primary_ts = (
        access
        or write
        or creation
        or fallback_timestamp
        or datetime.now(timezone.utc)
    )

    details = {
        "target_path": target_path,
        "target_size": target_size,
        "target_creation_time": isoformat_utc(creation) if creation else None,
        "target_access_time": isoformat_utc(access) if access else None,
        "target_write_time": isoformat_utc(write) if write else None,
        "drive_type": link_info.get("drive_type"),
        "volume_serial": link_info.get("volume_serial"),
        "volume_label": link_info.get("volume_label"),
        **string_data,
    }

    record = ArtifactRecord(
        source_type=source_type,
        timestamp=primary_ts,
        title=f"Shortcut → {target_path or name}",
        details=details,
        source_file=source_file,
    )

    reason = suspicious_path_reason(target_path)
    if reason:
        record.add_flag(f"Shortcut target is in a suspicious location. {reason}")
    if link_info.get("drive_type_id") == 2:
        record.add_flag(
            "Shortcut target is on removable media (possible USB device activity)"
        )
    return record
