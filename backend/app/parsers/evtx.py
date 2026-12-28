"""Windows Event Log logon events — real .evtx via python-evtx, plus a
JSON import format carrying the same fields (used by the sample data).

Events of interest (Security log):
  4624 successful logon · 4625 failed logon · 4634 logoff · 4672 special logon
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from ..models import ArtifactRecord

LOGON_EVENT_IDS = {4624, 4625, 4634, 4672}

_EVENT_LABELS = {
    4624: "Successful logon",
    4625: "Failed logon",
    4634: "Logoff",
    4672: "Special logon (admin privileges)",
}

_LOGON_TYPES = {
    2: "Interactive (console)",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive (RDP)",
    11: "CachedInteractive",
}


class EvtxError(ValueError):
    """Raised when an event-log source cannot be parsed."""


def _record_from_event(
    event_id: int,
    timestamp: datetime,
    user: str | None,
    ip_address: str | None,
    logon_type: int | None,
    workstation: str | None,
    source_file: str,
) -> ArtifactRecord:
    label = _EVENT_LABELS.get(event_id, f"Event {event_id}")
    who = user or "unknown user"
    title = f"{label}: {who}"
    if ip_address and ip_address not in ("-", "::1", "127.0.0.1"):
        title += f" from {ip_address}"
    return ArtifactRecord(
        source_type="evtx",
        timestamp=timestamp,
        title=title,
        details={
            "event_id": event_id,
            "event_label": label,
            "target_user": user,
            "ip_address": ip_address,
            "logon_type": logon_type,
            "logon_type_label": _LOGON_TYPES.get(logon_type) if logon_type else None,
            "workstation": workstation,
        },
        source_file=source_file,
    )


def _parse_evtx_xml(xml_text: str, source_file: str) -> ArtifactRecord | None:
    root = ET.fromstring(xml_text)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    def find_text(path: str) -> str | None:
        el = root.find(path, ns)
        return el.text.strip() if el is not None and el.text else None

    event_id_text = find_text("./e:System/e:EventID")
    if not event_id_text:
        return None
    event_id = int(event_id_text)
    if event_id not in LOGON_EVENT_IDS:
        return None

    time_el = root.find("./e:System/e:TimeCreated", ns)
    system_time = time_el.get("SystemTime") if time_el is not None else None
    if not system_time:
        return None
    timestamp = datetime.fromisoformat(system_time.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    data: dict[str, str] = {}
    for item in root.findall("./e:EventData/e:Data", ns):
        name = item.get("Name")
        if name and item.text:
            data[name] = item.text.strip()

    logon_type_raw = data.get("LogonType")
    return _record_from_event(
        event_id=event_id,
        timestamp=timestamp,
        user=data.get("TargetUserName"),
        ip_address=data.get("IpAddress"),
        logon_type=int(logon_type_raw) if logon_type_raw and logon_type_raw.isdigit() else None,
        workstation=data.get("WorkstationName") or find_text("./e:System/e:Computer"),
        source_file=source_file,
    )


def parse_evtx_file(path: str | Path) -> list[ArtifactRecord]:
    """Parse a real .evtx file, keeping only logon-related events."""
    path = Path(path)
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:  # pragma: no cover - dependency present in Phase 1
        raise EvtxError(
            "python-evtx is not installed; use the JSON import format instead"
        ) from exc

    records: list[ArtifactRecord] = []
    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    parsed = _parse_evtx_xml(record.xml(), str(path))
                except ET.ParseError:
                    continue
                if parsed is not None:
                    records.append(parsed)
    except Exception as exc:
        raise EvtxError(f"{path.name}: could not read EVTX file ({exc})") from exc
    return records


def _parse_iso_timestamp(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def parse_logon_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse logon events from JSON: a list of objects with keys
    event_id, timestamp (ISO-8601), target_user, ip_address,
    logon_type, workstation. A few common aliases are accepted.
    """
    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvtxError(f"{path.name}: invalid JSON ({exc})") from exc
    if isinstance(payload, dict):
        payload = payload.get("events", [])
    if not isinstance(payload, list):
        raise EvtxError(f"{path.name}: expected a JSON list of logon events")

    records: list[ArtifactRecord] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        event_id = entry.get("event_id", entry.get("EventID"))
        timestamp_raw = entry.get("timestamp", entry.get("TimeCreated"))
        if event_id is None or timestamp_raw is None:
            continue
        event_id = int(event_id)
        if event_id not in LOGON_EVENT_IDS:
            continue
        logon_type = entry.get("logon_type", entry.get("LogonType"))
        records.append(
            _record_from_event(
                event_id=event_id,
                timestamp=_parse_iso_timestamp(str(timestamp_raw)),
                user=entry.get("target_user", entry.get("TargetUserName")),
                ip_address=entry.get("ip_address", entry.get("IpAddress")),
                logon_type=int(logon_type) if logon_type is not None else None,
                workstation=entry.get("workstation", entry.get("WorkstationName")),
                source_file=str(path),
            )
        )
    return records
