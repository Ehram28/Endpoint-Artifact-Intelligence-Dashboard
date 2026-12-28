"""Windows Registry hive parser (NTUSER.DAT / SYSTEM / SOFTWARE).

Extracts the classic DFIR keys with the pure-Python ``python-registry``
library:

- **UserAssist** (NTUSER): ROT13-encoded program paths with run count
  and last-execution FILETIME.
- **USBSTOR** (SYSTEM): USB mass-storage device history (device name,
  serial, key last-write time).
- **Run / RunOnce** (NTUSER + SOFTWARE): autostart persistence entries.
- **RecentDocs** (NTUSER): recently opened documents (MRU order).

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import codecs
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

from ..common import filetime_to_datetime, suspicious_path_reason
from ..models import ArtifactRecord

USERASSIST_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
)
RUN_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
)
RECENTDOCS_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
)

# Known-folder GUIDs seen at the start of UserAssist value names.
KNOWN_FOLDER_GUIDS = {
    "{374DE290-123F-4565-9164-39C4925E467B}": r"%USERPROFILE%\Downloads",
    "{B4BFCC3A-DB2C-424C-B337-39CDB65743B8}": r"%USERPROFILE%\Desktop",
    "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": r"%USERPROFILE%\Documents",
}

_EXECUTABLE_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi")
_MAX_RECENT_DOCS = 20


class RegistryParseError(ValueError):
    """Raised when a file is not a parseable registry hive."""


def _rot13(text: str) -> str:
    return codecs.decode(text, "rot_13")


def _expand_known_folder(path: str) -> str:
    for guid, replacement in KNOWN_FOLDER_GUIDS.items():
        if path.upper().startswith(guid):
            return replacement + path[len(guid) :]
    return path


def _registry_record(
    timestamp: datetime,
    title: str,
    details: dict,
    source_file: str,
) -> ArtifactRecord:
    record = ArtifactRecord(
        source_type="registry",
        timestamp=timestamp,
        title=title,
        details=details,
        source_file=source_file,
    )
    category = details.get("category")
    if category == "run_key":
        command = str(details.get("command") or "")
        reason = suspicious_path_reason(command)
        if reason:
            record.add_flag(
                "Autostart (Run key) entry points to a user-writable "
                f"location — possible persistence. {reason}"
            )
    elif category == "usb":
        record.add_flag(
            "USB mass-storage device connected "
            f"({details.get('device_name') or 'unknown device'}) — "
            "correlate with file access around this time"
        )
    elif category == "recent_doc":
        filename = str(details.get("filename") or "")
        if filename.lower().endswith(_EXECUTABLE_EXTENSIONS):
            record.add_flag(
                f"Executable/script in RecentDocs ({filename}) — "
                "recently opened or run from Explorer"
            )
    return record


def _userassist_record(
    raw_name: str,
    run_count: int | None,
    last_execution: datetime | None,
    key_timestamp: datetime | None,
    source_file: str,
) -> ArtifactRecord:
    decoded = _expand_known_folder(_rot13(raw_name))
    program = decoded.rsplit("\\", 1)[-1]
    timestamp = last_execution or key_timestamp or datetime.now(timezone.utc)
    return _registry_record(
        timestamp=timestamp,
        title=f"UserAssist: {program} executed",
        details={
            "category": "userassist",
            "program_path": decoded,
            "run_count": run_count,
            "last_execution": last_execution.isoformat() if last_execution else None,
            "raw_value_name": raw_name,
        },
        source_file=source_file,
    )


def _usb_record(
    device_class: str,
    serial: str,
    friendly_name: str | None,
    key_timestamp: datetime | None,
    source_file: str,
) -> ArtifactRecord:
    device_name = friendly_name or device_class.replace("&", " ").strip("_ ")
    return _registry_record(
        timestamp=key_timestamp or datetime.now(timezone.utc),
        title=f"USB device connected: {device_name}",
        details={
            "category": "usb",
            "device_name": device_name,
            "device_class": device_class,
            "serial": serial,
            "key_last_write": key_timestamp.isoformat() if key_timestamp else None,
        },
        source_file=source_file,
    )


def _run_key_record(
    key_path: str,
    value_name: str,
    command: str,
    key_timestamp: datetime | None,
    source_file: str,
) -> ArtifactRecord:
    return _registry_record(
        timestamp=key_timestamp or datetime.now(timezone.utc),
        title=f"Run key persistence: {value_name}",
        details={
            "category": "run_key",
            "key_path": key_path,
            "value_name": value_name,
            "command": command,
            "key_last_write": key_timestamp.isoformat() if key_timestamp else None,
        },
        source_file=source_file,
    )


def _recent_doc_record(
    filename: str,
    mru_position: int,
    key_timestamp: datetime | None,
    source_file: str,
) -> ArtifactRecord:
    return _registry_record(
        timestamp=key_timestamp or datetime.now(timezone.utc),
        title=f"RecentDocs: {filename}",
        details={
            "category": "recent_doc",
            "filename": filename,
            "mru_position": mru_position,
            "key_last_write": key_timestamp.isoformat() if key_timestamp else None,
        },
        source_file=source_file,
    )


# ---------------------------------------------------------------------------
# Hive parsing (python-registry)
# ---------------------------------------------------------------------------


def _open_key(hive, key_path: str):
    try:
        return hive.open(key_path)
    except Exception:
        return None


def _key_timestamp(key) -> datetime | None:
    try:
        ts = key.timestamp()
    except Exception:
        return None
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _parse_userassist(hive, source_file: str) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    root = _open_key(hive, USERASSIST_KEY)
    if root is None:
        return records
    for guid_key in root.subkeys():
        count_key = _open_key(hive, f"{USERASSIST_KEY}\\{guid_key.name()}\\Count")
        if count_key is None:
            continue
        key_ts = _key_timestamp(count_key)
        for value in count_key.values():
            raw = value.raw_data() or b""
            run_count = None
            last_execution = None
            if len(raw) >= 8:
                run_count = struct.unpack_from("<I", raw, 4)[0]
            if len(raw) >= 68:
                last_execution = filetime_to_datetime(
                    struct.unpack_from("<Q", raw, 60)[0]
                )
            records.append(
                _userassist_record(
                    value.name(), run_count, last_execution, key_ts, source_file
                )
            )
    return records


def _parse_usbstor(hive, source_file: str) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    select = _open_key(hive, r"Select")
    current = 1
    if select is not None:
        try:
            current = int(select.value("Current").value())
        except Exception:
            current = 1
    for control_set in {current, 1, 2}:
        usbstor = _open_key(
            hive, f"ControlSet{control_set:03d}\\Enum\\USBSTOR"
        )
        if usbstor is None:
            continue
        for device_key in usbstor.subkeys():
            for instance_key in device_key.subkeys():
                friendly_name = None
                try:
                    friendly_name = str(instance_key.value("FriendlyName").value())
                except Exception:
                    friendly_name = None
                records.append(
                    _usb_record(
                        device_class=device_key.name(),
                        serial=instance_key.name(),
                        friendly_name=friendly_name,
                        key_timestamp=_key_timestamp(instance_key),
                        source_file=source_file,
                    )
                )
        if records:
            break
    return records


def _parse_run_keys(hive, source_file: str) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    for key_path in RUN_KEYS:
        key = _open_key(hive, key_path)
        if key is None:
            continue
        key_ts = _key_timestamp(key)
        for value in key.values():
            try:
                command = str(value.value())
            except Exception:
                command = ""
            records.append(
                _run_key_record(key_path, value.name(), command, key_ts, source_file)
            )
    return records


def _parse_recentdocs(hive, source_file: str) -> list[ArtifactRecord]:
    records: list[ArtifactRecord] = []
    key = _open_key(hive, RECENTDOCS_KEY)
    if key is None:
        return records
    key_ts = _key_timestamp(key)
    values = {v.name(): v for v in key.values()}
    order: list[int] = []
    mru = values.get("MRUListEx")
    if mru is not None and mru.raw_data():
        raw = mru.raw_data()
        for offset in range(0, len(raw) - 3, 4):
            index = struct.unpack_from("<I", raw, offset)[0]
            if index == 0xFFFFFFFF:
                break
            order.append(index)
    if not order:
        order = sorted(
            int(name) for name in values if name.isdigit()
        )
    for position, index in enumerate(order[:_MAX_RECENT_DOCS]):
        value = values.get(str(index))
        if value is None or not value.raw_data():
            continue
        # Value data is the UTF-16 filename, a null terminator, then
        # extra shell data. Decode first: splitting raw bytes on
        # b"\x00\x00" would eat the final character.
        filename = (
            value.raw_data().decode("utf-16-le", "ignore").split("\x00")[0]
        )
        if not filename:
            continue
        records.append(_recent_doc_record(filename, position, key_ts, source_file))
    return records


def parse_registry_hive(path: str | Path) -> list[ArtifactRecord]:
    """Parse a registry hive file (NTUSER.DAT, SYSTEM, SOFTWARE...)."""
    path = Path(path)
    data = path.read_bytes()[:4]
    if data != b"regf":
        raise RegistryParseError(f"{path.name}: not a registry hive (missing regf)")
    try:
        from Registry import Registry
    except ImportError as exc:  # pragma: no cover - dependency present
        raise RegistryParseError(
            "python-registry is not installed; use the JSON import format instead"
        ) from exc
    try:
        hive = Registry.Registry(str(path))
    except Exception as exc:
        raise RegistryParseError(f"{path.name}: could not open hive ({exc})") from exc

    source_file = str(path)
    records: list[ArtifactRecord] = []
    records += _parse_userassist(hive, source_file)
    records += _parse_usbstor(hive, source_file)
    records += _parse_run_keys(hive, source_file)
    records += _parse_recentdocs(hive, source_file)
    records.sort(key=lambda r: r.timestamp)
    return records


# ---------------------------------------------------------------------------
# JSON import
# ---------------------------------------------------------------------------

_CATEGORIES = ("userassist", "usb", "run_key", "recent_doc")


def parse_registry_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse registry entries from JSON: a list of objects with keys
    timestamp (ISO-8601) and category (userassist|usb|run_key|recent_doc),
    plus category fields — program_path/run_count (userassist),
    device_name/serial (usb), value_name/command/key_path (run_key),
    filename (recent_doc).
    """
    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RegistryParseError(f"{path.name}: invalid JSON ({exc})") from exc
    if isinstance(payload, dict):
        payload = payload.get("entries", [])
    if not isinstance(payload, list):
        raise RegistryParseError(f"{path.name}: expected a JSON list of registry entries")

    records: list[ArtifactRecord] = []
    for entry in payload:
        if not isinstance(entry, dict) or "timestamp" not in entry:
            continue
        category = entry.get("category")
        if category not in _CATEGORIES:
            continue
        timestamp = datetime.fromisoformat(
            str(entry["timestamp"]).replace("Z", "+00:00")
        )
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        source_file = str(path)
        if category == "userassist":
            program_path = str(entry.get("program_path") or "unknown")
            record = _registry_record(
                timestamp=timestamp,
                title=f"UserAssist: {program_path.rsplit(chr(92), 1)[-1]} executed",
                details={
                    "category": "userassist",
                    "program_path": program_path,
                    "run_count": entry.get("run_count"),
                    "last_execution": timestamp.isoformat(),
                },
                source_file=source_file,
            )
        elif category == "usb":
            record = _usb_record(
                device_class=str(entry.get("device_class") or ""),
                serial=str(entry.get("serial") or ""),
                friendly_name=entry.get("device_name"),
                key_timestamp=timestamp,
                source_file=source_file,
            )
        elif category == "run_key":
            record = _run_key_record(
                key_path=str(entry.get("key_path") or RUN_KEYS[0]),
                value_name=str(entry.get("value_name") or "unknown"),
                command=str(entry.get("command") or ""),
                key_timestamp=timestamp,
                source_file=source_file,
            )
        else:  # recent_doc
            record = _recent_doc_record(
                filename=str(entry.get("filename") or "unknown"),
                mru_position=int(entry.get("mru_position") or 0),
                key_timestamp=timestamp,
                source_file=source_file,
            )
        records.append(record)
    return records


def is_registry_json_entry(entry: object) -> bool:
    return isinstance(entry, dict) and entry.get("category") in _CATEGORIES
