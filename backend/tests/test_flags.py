"""Flag-rule tests: suspicious paths and failed-logon bursts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.common import suspicious_path_reason
from app.flags import flag_failed_logon_bursts
from app.models import ArtifactRecord

UTC = timezone.utc
BASE = datetime(2026, 12, 18, 23, 0, tzinfo=UTC)


def _failed_logon(user: str, minutes: int) -> ArtifactRecord:
    return ArtifactRecord(
        source_type="evtx",
        timestamp=BASE + timedelta(minutes=minutes),
        title=f"Failed logon: {user}",
        details={"event_id": 4625, "target_user": user},
    )


def test_suspicious_path_detection():
    assert suspicious_path_reason(r"C:\Users\a\Downloads\evil.exe")
    assert suspicious_path_reason(r"C:\Users\a\AppData\Local\Temp\x.dll")
    assert suspicious_path_reason(r"C:\Windows\Temp\run.exe")
    assert suspicious_path_reason(r"C:\Program Files\App\app.exe") is None
    assert suspicious_path_reason(r"C:\Windows\System32\svchost.exe") is None
    assert suspicious_path_reason(None) is None


def test_burst_of_three_within_ten_minutes_flagged():
    records = [_failed_logon("a.khan", m) for m in (0, 2, 5)]
    flag_failed_logon_bursts(records)
    assert all(r.flagged for r in records)
    assert all(
        sum("Failed-logon burst" in reason for reason in r.flag_reasons) == 1
        for r in records
    )


def test_two_failures_not_a_burst():
    records = [_failed_logon("a.khan", m) for m in (0, 3)]
    flag_failed_logon_bursts(records)
    assert not any(r.flagged for r in records)


def test_failures_spread_over_time_not_a_burst():
    records = [_failed_logon("a.khan", m) for m in (0, 20, 40)]
    flag_failed_logon_bursts(records)
    assert not any(r.flagged for r in records)


def test_burst_is_per_user():
    records = [
        _failed_logon("a.khan", 0),
        _failed_logon("b.ali", 1),
        _failed_logon("a.khan", 2),
        _failed_logon("b.ali", 3),
    ]
    flag_failed_logon_bursts(records)
    assert not any(r.flagged for r in records)


def test_burst_flagging_is_idempotent():
    records = [_failed_logon("a.khan", m) for m in (0, 1, 2, 4)]
    flag_failed_logon_bursts(records)
    flag_failed_logon_bursts(records)
    for record in records:
        burst_reasons = [r for r in record.flag_reasons if "burst" in r]
        assert len(burst_reasons) == 1
