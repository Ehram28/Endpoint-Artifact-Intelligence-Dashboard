"""Windows Timeline (ActivitiesCache.db) parser.

Windows 10/11 record app and file activity for the Timeline feature
in ``%LocalAppData%\\ConnectedDevicesPlatform\\<id>\\ActivitiesCache.db``
(SQLite, table ``Activity``). Each row carries the app identity
(``AppId`` JSON), start/end Unix times, an activity type, and a
``Payload`` JSON that for file activities includes ``displayText`` and
``contentUri`` (often a ``file:///`` URI).

The database is opened read-only; if a WAL sidecar is present the
files are copied to a temp directory first so un-checkpointed rows
are not missed and the evidence is never modified.

A JSON import format carries the same fields for sample data.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from ..common import is_archive_path, is_executable_path, suspicious_path_reason
from ..models import ArtifactRecord
from ._json_import import entry_timestamp, load_json_entries

_MAX_ROWS = 5000

# ActivityType values seen in the wild (Microsoft Connected Devices
# Platform); unknown values are reported numerically.
ACTIVITY_TYPES = {
    5: "app-engaged",
    6: "app-in-use",
    10: "clipboard",
    11: "user-engaged",
    15: "open-app",
    16: "open-file",
}


class WinTimelineError(ValueError):
    """Raised when a file is not a parseable ActivitiesCache.db."""


def _path_from_content_uri(content_uri: str | None) -> str | None:
    if not content_uri:
        return None
    if content_uri.lower().startswith("file:"):
        parsed = urlparse(content_uri)
        path = unquote(parsed.path)
        if parsed.netloc and parsed.netloc not in ("localhost",):
            path = f"\\\\{parsed.netloc}{path}"
        # /C:/Users/... -> C:\Users\...
        if len(path) >= 3 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return path.replace("/", "\\")
    return None


def _apply_timeline_flags(record: ArtifactRecord) -> None:
    path = str(record.details.get("file_path") or "")
    if not path:
        return
    if (is_archive_path(path) or is_executable_path(path)) and suspicious_path_reason(
        path
    ):
        kind = "archive" if is_archive_path(path) else "executable/script"
        record.add_flag(
            f"Windows Timeline shows a {kind} opened from a user-writable "
            f"location ({path.rsplit(chr(92), 1)[-1]})"
        )


def _timeline_record(
    timestamp: datetime,
    app_name: str | None,
    source_file: str,
    activity_type: int | str | None = None,
    display_text: str | None = None,
    content_uri: str | None = None,
    end_time: datetime | None = None,
    extra_details: dict | None = None,
) -> ArtifactRecord:
    file_path = _path_from_content_uri(content_uri)
    subject = display_text or (
        file_path.rsplit("\\", 1)[-1] if file_path else None
    )
    title = f"Timeline: {app_name or 'unknown app'}"
    if subject:
        title += f" — {subject}"
    details: dict = {
        "app_name": app_name,
        "activity_type": activity_type,
        "activity_type_name": ACTIVITY_TYPES.get(activity_type)
        if isinstance(activity_type, int)
        else None,
        "display_text": display_text,
        "content_uri": content_uri,
        "file_path": file_path,
        "end_time": end_time.isoformat() if end_time else None,
    }
    if extra_details:
        details.update(extra_details)
    record = ArtifactRecord(
        source_type="win_timeline",
        timestamp=timestamp,
        title=title,
        details=details,
        source_file=source_file,
    )
    _apply_timeline_flags(record)
    return record


def _unix_to_datetime(value: object) -> datetime | None:
    try:
        seconds = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if seconds <= 0:
        return None
    # Some builds store milliseconds.
    if seconds > 4102444800:
        seconds /= 1000
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _app_name_from_app_id(raw: object) -> str | None:
    if not raw:
        return None
    try:
        entries = json.loads(str(raw))
    except json.JSONDecodeError:
        return str(raw)
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry.get("application"):
                application = str(entry["application"])
                return application.rsplit("\\", 1)[-1]
    return None


def _query_activities(db_path: Path) -> list[sqlite3.Row]:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(Activity)")
        }
        if not columns:
            raise WinTimelineError("no Activity table (not ActivitiesCache.db)")
        wanted = [
            c
            for c in (
                "Id", "AppId", "ActivityType", "StartTime", "EndTime",
                "LastModifiedTime", "Payload",
            )
            if c in columns
        ]
        return conn.execute(
            f"SELECT {', '.join(wanted)} FROM Activity "
            f"ORDER BY StartTime LIMIT {_MAX_ROWS}"
        ).fetchall()
    finally:
        conn.close()


def parse_activities_cache(path: str | Path) -> list[ArtifactRecord]:
    """Parse an ActivitiesCache.db SQLite database."""
    path = Path(path)
    if path.read_bytes()[:15] != b"SQLite format 3":
        raise WinTimelineError(f"{path.name}: not a SQLite database")

    wal = path.with_name(path.name + "-wal")
    if wal.exists():
        # Copy db+wal+shm so SQLite can replay the WAL without ever
        # writing to the evidence files.
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / path.name
            shutil.copyfile(path, copied)
            shutil.copyfile(wal, Path(tmp) / wal.name)
            shm = path.with_name(path.name + "-shm")
            if shm.exists():
                shutil.copyfile(shm, Path(tmp) / shm.name)
            rows = _query_activities(copied)
    else:
        rows = _query_activities(path)

    records: list[ArtifactRecord] = []
    for row in rows:
        data = dict(row)
        timestamp = _unix_to_datetime(data.get("StartTime")) or _unix_to_datetime(
            data.get("LastModifiedTime")
        )
        if timestamp is None:
            continue
        payload: dict = {}
        if data.get("Payload"):
            try:
                parsed = json.loads(str(data["Payload"]))
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = {}
        app_name = payload.get("appDisplayName") or _app_name_from_app_id(
            data.get("AppId")
        )
        records.append(
            _timeline_record(
                timestamp=timestamp,
                app_name=str(app_name) if app_name else None,
                source_file=str(path),
                activity_type=data.get("ActivityType"),
                display_text=payload.get("displayText"),
                content_uri=payload.get("contentUri"),
                end_time=_unix_to_datetime(data.get("EndTime")),
                extra_details={"activity_id": data.get("Id")},
            )
        )
    records.sort(key=lambda r: r.timestamp)
    return records


def parse_win_timeline_json(path: str | Path) -> list[ArtifactRecord]:
    """Parse Windows Timeline entries from JSON: objects with
    timestamp, activity_type, and optional app_name, display_text,
    content_uri, end_time.
    """
    path = Path(path)
    records: list[ArtifactRecord] = []
    for entry in load_json_entries(path, WinTimelineError):
        timestamp = entry_timestamp(entry)
        if timestamp is None:
            continue
        from ..common import parse_iso_timestamp

        records.append(
            _timeline_record(
                timestamp=timestamp,
                app_name=entry.get("app_name"),
                source_file=str(path),
                activity_type=entry.get("activity_type"),
                display_text=entry.get("display_text"),
                content_uri=entry.get("content_uri"),
                end_time=parse_iso_timestamp(entry.get("end_time")),
            )
        )
    return records
