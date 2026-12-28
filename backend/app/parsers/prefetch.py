"""Windows Prefetch (.pf) parser — pure Python, no Windows APIs.

Supports the uncompressed format (versions 17/23/26/30/31) and the
MAM-compressed container used by Windows 10/11, decompressed with the
pure-Python Xpress Huffman codec in :mod:`.xpress`.
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import filetime_to_datetime, isoformat_utc, suspicious_path_reason
from ..models import ArtifactRecord
from .xpress import XpressError, decompress_xpress_huffman

MAM_SIGNATURE = b"MAM\x04"
SCCA_SIGNATURE = b"SCCA"

# Offsets that differ between Prefetch format versions.
# version -> (last-run FILETIME offsets, run-count offset)
_LAYOUTS: dict[int, tuple[list[int], int]] = {
    17: ([0x78], 0x90),  # Windows XP
    23: ([0x80], 0x98),  # Windows Vista / 7
    26: ([0x80 + 8 * i for i in range(8)], 0xD0),  # Windows 8
    30: ([0x80 + 8 * i for i in range(8)], 0xD0),  # Windows 10
    31: ([0x80 + 8 * i for i in range(8)], 0xD0),  # Windows 11
}

_FILENAME_STRINGS_OFFSET_FIELD = 0x64
_FILENAME_STRINGS_SIZE_FIELD = 0x68


class PrefetchError(ValueError):
    """Raised when a file is not a parseable Prefetch file."""


def _read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _read_filetime(data: bytes, offset: int) -> datetime | None:
    if offset + 8 > len(data):
        return None
    return filetime_to_datetime(struct.unpack_from("<Q", data, offset)[0])


def _referenced_paths(data: bytes) -> list[str]:
    """Extract the UTF-16LE filename-strings block (referenced files)."""
    if len(data) < _FILENAME_STRINGS_SIZE_FIELD + 4:
        return []
    offset = _read_u32(data, _FILENAME_STRINGS_OFFSET_FIELD)
    size = _read_u32(data, _FILENAME_STRINGS_SIZE_FIELD)
    if offset == 0 or size == 0 or offset >= len(data):
        return []
    blob = data[offset : offset + size]
    text = blob.decode("utf-16-le", errors="ignore")
    return [part for part in text.split("\x00") if part.strip()]


def parse_prefetch(path: str | Path) -> ArtifactRecord:
    """Parse one .pf file into a normalised artifact record."""
    path = Path(path)
    data = path.read_bytes()
    if len(data) < 0x54:
        raise PrefetchError(f"{path.name}: file too small to be Prefetch")

    if data[:4] == MAM_SIGNATURE:
        return _parse_mam_prefetch(path, data)
    return _parse_prefetch_bytes(data, path)


def _parse_mam_prefetch(path: Path, data: bytes) -> ArtifactRecord:
    """Decompress a MAM container, then parse the SCCA payload."""
    uncompressed_size = _read_u32(data, 4) if len(data) >= 8 else None
    try:
        if uncompressed_size is None or uncompressed_size == 0:
            raise XpressError("missing uncompressed size in MAM header")
        payload = decompress_xpress_huffman(data[8:], uncompressed_size)
    except XpressError as exc:
        # Keep the artifact visible even if the stream is corrupt,
        # rather than dropping the evidence file entirely.
        return ArtifactRecord(
            source_type="prefetch",
            timestamp=datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc),
            title=f"{path.name}: MAM-compressed Prefetch (decompression failed)",
            details={
                "compressed": True,
                "compression": "MAM (Xpress Huffman)",
                "uncompressed_size": uncompressed_size,
                "note": f"Windows 10/11 compressed Prefetch; decompression failed: {exc}",
            },
            source_file=str(path),
        )
    record = _parse_prefetch_bytes(payload, path)
    record.details["compressed"] = True
    record.details["compression"] = "MAM (Xpress Huffman)"
    record.details["uncompressed_size"] = uncompressed_size
    return record


def _parse_prefetch_bytes(data: bytes, path: Path) -> ArtifactRecord:
    """Parse an uncompressed SCCA Prefetch payload."""
    version = _read_u32(data, 0x00)
    if data[0x04:0x08] != SCCA_SIGNATURE:
        raise PrefetchError(f"{path.name}: missing SCCA signature — not a Prefetch file")
    if version not in _LAYOUTS:
        raise PrefetchError(f"{path.name}: unknown Prefetch format version {version}")

    file_size = _read_u32(data, 0x0C)
    exe_name = (
        data[0x10:0x4C].decode("utf-16-le", errors="ignore").split("\x00")[0].strip()
    )
    prefetch_hash = _read_u32(data, 0x4C)

    run_time_offsets, run_count_offset = _LAYOUTS[version]
    last_run_times = [
        dt for dt in (_read_filetime(data, off) for off in run_time_offsets) if dt
    ]
    last_run_times.sort(reverse=True)
    run_count = _read_u32(data, run_count_offset) if run_count_offset + 4 <= len(data) else 0

    referenced = _referenced_paths(data)
    exe_path = next(
        (p for p in referenced if p.upper().endswith("\\" + exe_name.upper())),
        None,
    )

    primary_ts = (
        last_run_times[0]
        if last_run_times
        else datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    )

    record = ArtifactRecord(
        source_type="prefetch",
        timestamp=primary_ts,
        title=f"Executed {exe_name} ({run_count} run{'s' if run_count != 1 else ''})",
        details={
            "executable": exe_name,
            "executable_path": exe_path,
            "format_version": version,
            "run_count": run_count,
            "last_run_times": [isoformat_utc(dt) for dt in last_run_times],
            "prefetch_hash": f"{prefetch_hash:08X}",
            "file_size": file_size,
            "referenced_files": referenced[:50],
            "compressed": False,
        },
        source_file=str(path),
    )

    reason = suspicious_path_reason(exe_path)
    if reason:
        record.add_flag(f"{exe_name} executed from a suspicious location. {reason}")
    return record
