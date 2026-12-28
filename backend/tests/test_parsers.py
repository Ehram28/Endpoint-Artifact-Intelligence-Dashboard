"""Parser tests against generated fixtures with known ground truth."""

from __future__ import annotations

import struct
from datetime import datetime, timezone

import pytest

from app.parsers import (
    detect_and_parse,
    parse_browser_history,
    parse_lnk,
    parse_logon_json,
    parse_prefetch,
)
from app.parsers.lnk import LnkError
from app.parsers.prefetch import PrefetchError
from app.sample import write_browser_history, write_lnk, write_prefetch

UTC = timezone.utc
FLAGGED_HOST = "mega" + ".nz"


def test_prefetch_v30_full_parse(tmp_path):
    run_times = [
        datetime(2026, 12, 18, 23, 31, tzinfo=UTC),
        datetime(2026, 12, 17, 10, 0, tzinfo=UTC),
    ]
    path = write_prefetch(
        tmp_path / "EVIL.EXE-12345678.pf",
        "EVIL.EXE",
        run_count=3,
        last_run_times=run_times,
        referenced_paths=[r"C:\Users\test\Downloads\EVIL.EXE", r"C:\Windows\System32\NTDLL.DLL"],
        version=30,
    )
    record = parse_prefetch(path)
    assert record.source_type == "prefetch"
    assert record.details["executable"] == "EVIL.EXE"
    assert record.details["executable_path"] == r"C:\Users\test\Downloads\EVIL.EXE"
    assert record.details["run_count"] == 3
    assert record.details["format_version"] == 30
    assert record.timestamp == run_times[0]
    assert len(record.details["last_run_times"]) == 2
    assert record.flagged  # executed from Downloads
    assert any("Downloads" in reason for reason in record.flag_reasons)


@pytest.mark.parametrize("version", [17, 23, 26, 31])
def test_prefetch_other_versions(tmp_path, version):
    path = write_prefetch(
        tmp_path / f"APP.EXE-{version}.pf",
        "APP.EXE",
        run_count=5,
        last_run_times=[datetime(2026, 12, 18, 9, 0, tzinfo=UTC)],
        referenced_paths=[r"C:\Program Files\App\APP.EXE"],
        version=version,
    )
    record = parse_prefetch(path)
    assert record.details["format_version"] == version
    assert record.details["run_count"] == 5
    assert record.timestamp == datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
    assert not record.flagged


def test_prefetch_mam_corrupt_reported_not_crashed(tmp_path):
    path = tmp_path / "CHROME.EXE-ABCDEF12.pf"
    path.write_bytes(b"MAM\x04" + struct.pack("<I", 54321) + b"\x00" * 200)
    record = parse_prefetch(path)
    assert record.details["compressed"] is True
    assert record.details["uncompressed_size"] == 54321
    assert "decompression failed" in record.title


def test_prefetch_rejects_non_prefetch(tmp_path):
    path = tmp_path / "fake.pf"
    path.write_bytes(b"NOTAPREFETCHFILE" * 10)
    with pytest.raises(PrefetchError):
        parse_prefetch(path)


def test_lnk_parse_with_volume_info(tmp_path):
    path = write_lnk(
        tmp_path / "report.lnk",
        r"E:\backup\client_data.zip",
        creation=datetime(2026, 12, 18, 23, 35, tzinfo=UTC),
        access=datetime(2026, 12, 18, 23, 35, tzinfo=UTC),
        write=datetime(2026, 12, 18, 23, 34, tzinfo=UTC),
        target_size=84_221_952,
        drive_type=2,
        volume_label="USB BACKUP",
        volume_serial=0x77AA10FE,
    )
    record = parse_lnk(path)
    assert record.source_type == "lnk"
    assert record.details["target_path"] == r"E:\backup\client_data.zip"
    assert record.details["target_size"] == 84_221_952
    assert record.details["drive_type"] == "Removable"
    assert record.details["volume_label"] == "USB BACKUP"
    assert record.details["volume_serial"] == "77AA10FE"
    assert record.timestamp == datetime(2026, 12, 18, 23, 35, tzinfo=UTC)
    assert record.flagged  # removable media
    assert any("removable" in reason for reason in record.flag_reasons)


def test_lnk_rejects_garbage(tmp_path):
    path = tmp_path / "bad.lnk"
    path.write_bytes(b"\x00" * 100)
    with pytest.raises(LnkError):
        parse_lnk(path)


def test_logon_json_parse(sample_dir):
    records = parse_logon_json(sample_dir / "logon_events.json")
    assert len(records) == 9
    by_id = {}
    for record in records:
        by_id[record.details["event_id"]] = by_id.get(record.details["event_id"], 0) + 1
    assert by_id == {4624: 2, 4625: 4, 4634: 2, 4672: 1}
    rdp_success = [
        r for r in records
        if r.details["event_id"] == 4624 and r.details["logon_type"] == 10
    ]
    assert len(rdp_success) == 1
    assert rdp_success[0].details["ip_address"] == "185.220.101.47"
    assert rdp_success[0].details["target_user"] == "a.khan"
    assert "RDP" in rdp_success[0].details["logon_type_label"]


def test_browser_history_parse_and_flags(tmp_path):
    path = write_browser_history(
        tmp_path / "History",
        [
            {"url": "https://example.com/page", "title": "Example",
             "visit_count": 2, "visited_at": datetime(2026, 12, 18, 10, 0, tzinfo=UTC)},
            {"url": f"https://{FLAGGED_HOST}/folder/abc", "title": "File share",
             "visit_count": 1, "visited_at": datetime(2026, 12, 18, 23, 24, tzinfo=UTC)},
        ],
    )
    records = parse_browser_history(path)
    assert len(records) == 2
    normal, flagged = records
    assert normal.details["domain"] == "example.com"
    assert normal.timestamp == datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
    assert not normal.flagged
    assert flagged.flagged
    assert any(FLAGGED_HOST in reason for reason in flagged.flag_reasons)


def test_detect_and_parse_by_extension(sample_dir):
    prefetch = detect_and_parse(sample_dir / "Prefetch" / "OUTLOOK.EXE-1A2B3C4D.pf")
    assert len(prefetch) == 1 and prefetch[0].source_type == "prefetch"
    history = detect_and_parse(sample_dir / "History")
    assert len(history) == 5 and all(r.source_type == "browser" for r in history)


def test_detect_and_parse_unknown_type(tmp_path):
    path = tmp_path / "mystery.xyz"
    path.write_bytes(b"hello world, not an artifact")
    with pytest.raises(ValueError, match="unrecognised"):
        detect_and_parse(path)
