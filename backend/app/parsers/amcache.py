"""Amcache.hve parser.

Amcache records programs and files Windows has seen, including a SHA1
of each binary — the classic way to prove a suspicious executable
existed even after deletion. Two layouts are supported:

- **Windows 10+**: ``Root\\InventoryApplicationFile\\<FileId>`` keys
  with named values (``LowerCaseLongPath``, ``Name``, ``Size``,
  ``Publisher``, ``ProductName``, ``Version``, ``LinkDate``, ...).
  The key name / ``FileId`` value is ``0000`` + SHA1.
- **Windows 8/8.1**: ``Root\\File\\<VolumeGuid>\\<FileId>`` keys with
  numeric value names; value ``15`` holds the full path. Other values
  are preserved raw in the record details rather than guessed at.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..common import parse_iso_timestamp, suspicious_path_reason
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries

_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MAX_ENTRIES = 5000


class AmcacheError(ValueError):
    """Raised when a file is not a parseable Amcache hive."""


def _sha1_from_file_id(file_id: str | None) -> str | None:
    if not file_id:
        return None
    candidate = file_id.strip().lower()
    if candidate.startswith("0000"):
        candidate = candidate[4:]
    return candidate if _SHA1_RE.match(candidate) else None


def _apply_amcache_flags(record: ArtifactRecord) -> None:
    path = str(record.details.get("full_path") or "")
    reason = suspicious_path_reason(path)
    if reason:
        record.add_flag(f"Amcache binary is in a suspicious location. {reason}")
    publisher = record.details.get("publisher")
    if publisher is not None and not str(publisher).strip():
        record.add_flag(
            "Amcache records no publisher for this binary "
            "(unsigned or unknown origin)"
        )


def _amcache_record(
    timestamp: datetime,
    full_path: str,
    source_file: str,
    sha1: str | None = None,
    file_size: int | None = None,
    publisher: str | None = None,
    product_name: str | None = None,
    version: str | None = None,
    link_date: str | None = None,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    name = full_path.rsplit("\\", 1)[-1] or full_path
    details: dict = {
        "full_path": full_path,
        "file_name": name,
        "sha1": sha1,
        "file_size": file_size,
        "publisher": publisher,
        "product_name": product_name,
        "version": version,
        "link_date": link_date,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="amcache",
        timestamp=timestamp,
        title=f"Amcache: {name}",
        details=details,
        source_file=source_file,
    )
    _apply_amcache_flags(record)
    return record


def _value_str(key, name: str) -> str | None:
    try:
        value = key.value(name).value()
    except Exception:
        return None
    return None if value is None else str(value)


def _value_int(key, name: str) -> int | None:
    try:
        value = key.value(name).value()
    except Exception:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _key_timestamp(key) -> datetime | None:
    try:
        ts = key.timestamp()
    except Exception:
        return None
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _parse_link_date(raw: str | None) -> datetime | None:
    """Amcache LinkDate is a string like '12/18/2026 23:31:00' (UTC)."""
    if not raw:
        return None
    parsed = parse_iso_timestamp(raw)
    if parsed:
        return parsed
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw.strip(), fmt).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue
    return None


def _parse_inventory_application_file(hive, source_file: str) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    try:
        root = hive.open(r"Root\InventoryApplicationFile")
    except Exception:
        return records
    for file_key in root.subkeys():
        if len(records) >= _MAX_ENTRIES:
            break
        full_path = _value_str(file_key, "LowerCaseLongPath") or _value_str(
            file_key, "Name"
        )
        if not full_path:
            continue
        link_date_raw = _value_str(file_key, "LinkDate")
        timestamp = (
            _parse_link_date(link_date_raw)
            or _key_timestamp(file_key)
            or datetime.now(timezone.utc)
        )
        records.append(
            _amcache_record(
                timestamp=timestamp,
                full_path=full_path,
                source_file=source_file,
                sha1=_sha1_from_file_id(
                    _value_str(file_key, "FileId") or file_key.name()
                ),
                file_size=_value_int(file_key, "Size"),
                publisher=_value_str(file_key, "Publisher"),
                product_name=_value_str(file_key, "ProductName"),
                version=_value_str(file_key, "Version"),
                link_date=link_date_raw,
                extra_details={"amcache_layout": "InventoryApplicationFile"},
            )
        )
    return records


def _parse_legacy_file_keys(hive, source_file: str) -> list[ArtifactRecord]:
    """Windows 8/8.1 Root\\File\\<VolumeGuid>\\<FileId> entries."""
    records: list[ArtifactRecord] = []
    try:
        root = hive.open(r"Root\File")
    except Exception:
        return records
    for volume_key in root.subkeys():
        for file_key in volume_key.subkeys():
            if len(records) >= _MAX_ENTRIES:
                return records
            # Value "15" is the documented full-path value in this
            # layout; fall back to any value that looks like a path.
            full_path = _value_str(file_key, "15")
            raw_values: dict[str, str] = {}
            for value in file_key.values():
                try:
                    raw_values[value.name()] = str(value.value())[:200]
                except Exception:
                    continue
            if not full_path:
                for candidate in raw_values.values():
                    if ":\\" in candidate:
                        full_path = candidate
                        break
            if not full_path:
                continue
            records.append(
                _amcache_record(
                    timestamp=_key_timestamp(file_key)
                    or datetime.now(timezone.utc),
                    full_path=full_path,
                    source_file=source_file,
                    sha1=_sha1_from_file_id(file_key.name()),
                    publisher=None,
                    extra_details={
                        "amcache_layout": "Root\\File (legacy)",
                        "volume_guid": volume_key.name(),
                        "raw_values": raw_values,
                    },
                )
            )
    return records


def parse_amcache_hive(path: str | Path) -> list[ArtifactRecord]:
    """Parse an Amcache.hve hive (empty list if it holds no entries)."""
    path = Path(path)
    if path.read_bytes()[:4] != b"regf":
        raise AmcacheError(f"{path.name}: not a registry hive (missing regf)")
    try:
        from Registry import Registry
    except ImportError as exc:  # pragma: no cover - dependency present
        raise AmcacheError("python-registry is not installed") from exc
    try:
        hive = Registry.Registry(str(path))
    except Exception as exc:
        raise AmcacheError(f"{path.name}: could not open hive ({exc})") from exc

    records = _parse_inventory_application_file(hive, str(path))
    records += _parse_legacy_file_keys(hive, str(path))
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_amcache_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse Amcache entries from JSON: objects with timestamp,
    full_path, sha1, and optional file_size, publisher, product_name,
    version, link_date.
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, AmcacheError):
        timestamp = entry_timestamp(entry)
        full_path = entry.get("full_path") or entry.get("path")
        if timestamp is None or not full_path:
            continue
        records.append(
            _amcache_record(
                timestamp=timestamp,
                full_path=str(full_path),
                source_file=str(path),
                sha1=_sha1_from_file_id(str(entry.get("sha1") or "")),
                file_size=entry.get("file_size"),
                publisher=entry.get("publisher"),
                product_name=entry.get("product_name"),
                version=entry.get("version"),
                link_date=entry.get("link_date"),
            )
        )
    return records
