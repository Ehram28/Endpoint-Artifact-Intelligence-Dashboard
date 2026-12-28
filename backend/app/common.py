"""Shared helpers: Windows/Chrome timestamp conversion and path checks."""

from __future__ import annotations

from datetime import datetime, timezone

# Seconds between the Windows FILETIME epoch (1601-01-01) and the Unix epoch.
_EPOCH_DIFF_SECONDS = 11644473600


def filetime_to_datetime(filetime: int) -> datetime | None:
    """Convert a Windows FILETIME (100 ns ticks since 1601-01-01 UTC).

    Returns None for zero / implausible values, which artifact files use
    to mean "not set".
    """
    if not filetime:
        return None
    unix_seconds = filetime / 10_000_000 - _EPOCH_DIFF_SECONDS
    # Reject values outside a sane forensic window (1990 .. 2100).
    if unix_seconds < 631152000 or unix_seconds > 4102444800:
        return None
    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)


def datetime_to_filetime(dt: datetime) -> int:
    """Convert an aware datetime to a Windows FILETIME value."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    unix_seconds = dt.timestamp()
    return int((unix_seconds + _EPOCH_DIFF_SECONDS) * 10_000_000)


def chrome_time_to_datetime(chrome_time: int) -> datetime | None:
    """Convert a Chrome timestamp (microseconds since 1601-01-01 UTC)."""
    if not chrome_time:
        return None
    unix_seconds = chrome_time / 1_000_000 - _EPOCH_DIFF_SECONDS
    if unix_seconds < 631152000 or unix_seconds > 4102444800:
        return None
    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)


def datetime_to_chrome_time(dt: datetime) -> int:
    """Convert an aware datetime to a Chrome timestamp."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt.timestamp() + _EPOCH_DIFF_SECONDS) * 1_000_000)


def isoformat_utc(dt: datetime) -> str:
    """ISO-8601 string in UTC, e.g. 2026-12-19T23:20:00+00:00."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


# Directories that legitimate installed software rarely executes from.
SUSPICIOUS_PATH_MARKERS = ("\\temp\\", "\\appdata\\", "\\downloads\\")


def suspicious_path_reason(path: str | None) -> str | None:
    """Return an explainable flag reason if *path* sits in a risky folder."""
    if not path:
        return None
    lowered = path.replace("/", "\\").lower()
    for marker in SUSPICIOUS_PATH_MARKERS:
        if marker in lowered:
            folder = marker.strip("\\").capitalize()
            return f"Path is under the {folder} folder, a common malware staging location"
    return None
