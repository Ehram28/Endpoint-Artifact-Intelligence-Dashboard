"""Phase 4 parser tests: Recycle Bin, ShimCache, Amcache, ShellBags,
$MFT, Windows Timeline.

Fixtures are hand-built byte-by-byte from the format specifications
($I v1/v2, 10ts AppCompatCache blob, FILE records with USA fixup,
shell items) or via the Phase 3 regf hive writer read back through
python-registry — the same library the parsers use.
"""

from __future__ import annotations

import json
import sqlite3
import struct
import uuid
from datetime import datetime, timezone

import pytest

from app.common import datetime_to_filetime
from app.parsers import detect_and_parse
from app.parsers.amcache import parse_amcache_hive
from app.parsers.mft import MftError, parse_mft_file
from app.parsers.recyclebin import RecycleBinError, parse_recyclebin_i
from app.parsers.shellbags import parse_shellbags_hive
from app.parsers.shimcache import (
    ShimCacheError,
    parse_shimcache_blob,
    parse_shimcache_hive,
)
from app.parsers.win_timeline import WinTimelineError, parse_activities_cache
from tests.hive_fixture import HiveBuilder

UTC = timezone.utc
WHEN = datetime(2026, 12, 18, 23, 31, tzinfo=UTC)
REG_SZ, REG_BINARY, REG_DWORD = 1, 3, 4


def _sz(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


# ----------------------------------------------------------------------
# Recycle Bin $I
# ----------------------------------------------------------------------

def _i_file_v2(original_path: str, size: int, deleted: datetime) -> bytes:
    path_bytes = original_path.encode("utf-16-le") + b"\x00\x00"
    return (
        struct.pack("<QQQI", 2, size, datetime_to_filetime(deleted),
                    len(original_path) + 1)
        + path_bytes
    )


def _i_file_v1(original_path: str, size: int, deleted: datetime) -> bytes:
    field = original_path.encode("utf-16-le").ljust(520, b"\x00")
    return struct.pack("<QQQ", 1, size, datetime_to_filetime(deleted)) + field


def test_recyclebin_v2_archive_cleanup_flag(tmp_path):
    path = tmp_path / "$I7X2K9P.zip"
    path.write_bytes(
        _i_file_v2(r"C:\Users\a.khan\Documents\client_data_2026.zip",
                   84_221_952, WHEN)
    )
    record = parse_recyclebin_i(path)
    assert record.source_type == "recyclebin"
    assert record.timestamp == WHEN
    assert record.details["file_size"] == 84_221_952
    assert record.details["format_version"] == 2
    assert record.details["paired_content_file"] == "$R7X2K9P.zip"
    assert record.flagged
    assert any("staging cleanup" in r for r in record.flag_reasons)


def test_recyclebin_v1_deleted_executable_flag(tmp_path):
    path = tmp_path / "$IABC123.exe"
    path.write_bytes(
        _i_file_v1(r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE", 100, WHEN)
    )
    record = parse_recyclebin_i(path)
    assert record.details["format_version"] == 1
    assert record.flagged
    assert any("Deleted executable" in r for r in record.flag_reasons)


def test_recyclebin_rejects_bad_version(tmp_path):
    path = tmp_path / "$IBAD999.bin"
    path.write_bytes(struct.pack("<QQQ", 9, 1, 0) + b"\x00" * 64)
    with pytest.raises(RecycleBinError):
        parse_recyclebin_i(path)


# ----------------------------------------------------------------------
# ShimCache
# ----------------------------------------------------------------------

def _shimcache_entry(path: str, modified: datetime, executed: bool) -> bytes:
    path_bytes = path.encode("utf-16-le")
    data = struct.pack("<I", 0x2 if executed else 0x0) + b"\x00" * 4
    body = (
        struct.pack("<H", len(path_bytes))
        + path_bytes
        + struct.pack("<Q", datetime_to_filetime(modified))
        + struct.pack("<I", len(data))
        + data
    )
    # entry_size counts the bytes after the size field (12-byte prefix
    # of signature + unknown + size excluded).
    return b"10ts" + struct.pack("<II", 0, len(body)) + body


def _shimcache_blob() -> bytes:
    return b"\x00" * 128 + _shimcache_entry(
        r"\??\C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE", WHEN, True
    ) + _shimcache_entry(
        r"\SystemRoot\System32\svchost.exe",
        datetime(2026, 12, 18, 9, 0, tzinfo=UTC),
        False,
    )


def test_shimcache_blob_parse_and_flags():
    records = parse_shimcache_blob(_shimcache_blob(), source_file="blob")
    assert len(records) == 2
    by_name = {r.details["executable_path"].rsplit("\\", 1)[-1]: r for r in records}
    invoice = by_name["INVOICE_VIEWER.EXE"]
    assert invoice.details["executable_path"] == (
        r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE"
    )
    assert invoice.details["executed"] is True
    assert invoice.flagged
    assert any("execution flag" in r for r in invoice.flag_reasons)
    svchost = by_name["svchost.exe"]
    assert svchost.details["executable_path"] == r"C:\Windows\System32\svchost.exe"
    assert svchost.details["executed"] is False
    assert not svchost.flagged


def test_shimcache_from_system_hive(tmp_path):
    builder = HiveBuilder()
    builder.set_value("Select", "Current", REG_DWORD, struct.pack("<I", 1))
    builder.set_value(
        r"ControlSet001\Control\Session Manager\AppCompatCache",
        "AppCompatCache",
        REG_BINARY,
        _shimcache_blob(),
    )
    path = tmp_path / "SYSTEM"
    path.write_bytes(builder.build())
    records = parse_shimcache_hive(path)
    assert len(records) == 2
    # Combined hive dispatch finds the same records.
    combined = detect_and_parse(path)
    assert {r.source_type for r in combined} == {"shimcache"}
    assert len(combined) == 2


def test_shimcache_rejects_garbage():
    with pytest.raises(ShimCacheError):
        parse_shimcache_blob(b"\x00" * 256, source_file="x")


# ----------------------------------------------------------------------
# Amcache
# ----------------------------------------------------------------------

def test_amcache_inventory_and_legacy(tmp_path):
    builder = HiveBuilder()
    sha1 = "7c4a8d09ca3762af61e59520943dc26494f8941b"
    key = rf"Root\InventoryApplicationFile\0000{sha1}"
    builder.set_value(key, "LowerCaseLongPath", REG_SZ,
                      _sz(r"c:\users\a.khan\downloads\invoice_viewer.exe"))
    builder.set_value(key, "Publisher", REG_SZ, _sz(""))
    builder.set_value(key, "Size", REG_DWORD, struct.pack("<I", 1_204_224))
    builder.set_value(key, "LinkDate", REG_SZ, _sz("12/18/2026 23:31:00"))
    legacy_sha1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
    legacy_key = rf"Root\File\{{11111111-2222-3333-4444-555555555555}}\0000{legacy_sha1}"
    builder.set_value(
        legacy_key, "15", REG_SZ,
        _sz(r"c:\program files\microsoft office\root\office16\outlook.exe"),
    )
    path = tmp_path / "Amcache.hve"
    path.write_bytes(builder.build())

    records = parse_amcache_hive(path)
    assert len(records) == 2
    invoice = next(r for r in records if "invoice" in r.title.lower())
    assert invoice.details["sha1"] == sha1
    assert invoice.details["file_size"] == 1_204_224
    assert invoice.timestamp == WHEN
    assert invoice.flagged
    assert any("no publisher" in r for r in invoice.flag_reasons)
    outlook = next(r for r in records if "outlook" in r.title.lower())
    assert outlook.details["sha1"] == legacy_sha1
    assert outlook.details["amcache_layout"] == "Root\\File (legacy)"
    assert not outlook.flagged


# ----------------------------------------------------------------------
# ShellBags
# ----------------------------------------------------------------------

def _root_item(guid: str) -> bytes:
    return struct.pack("<HB", 0x14, 0x1F) + b"\x00" + uuid.UUID(guid).bytes_le


def _drive_item(drive: str) -> bytes:
    name = drive.encode("ascii") + b"\x00"
    return struct.pack("<HB", 3 + len(name), 0x2F) + name


def _folder_item(name: str) -> bytes:
    primary = name.encode("ascii") + b"\x00"
    body = (
        struct.pack("<HB", 0, 0x31)
        + b"\x00"
        + struct.pack("<I", 0)       # file size
        + struct.pack("<I", 0)       # DOS datetime
        + struct.pack("<H", 0x10)    # attributes: directory
        + primary
    )
    return struct.pack("<H", len(body)) + body[2:]


def test_shellbags_reconstructs_usb_folder(tmp_path):
    builder = HiveBuilder()
    bagmru = r"Software\Microsoft\Windows\Shell\BagMRU"
    builder.set_value(bagmru, "0", REG_BINARY,
                      _root_item("20d04fe0-3aea-1069-a2d8-08002b30309d"))
    builder.set_value(bagmru + r"\0", "0", REG_BINARY, _drive_item("E:\\"))
    builder.set_value(bagmru + r"\0\0", "0", REG_BINARY, _folder_item("backup"))
    builder.add_key(bagmru + r"\0\0\0")
    path = tmp_path / "NTUSER.DAT"
    path.write_bytes(builder.build())

    records = parse_shellbags_hive(path)
    paths = [r.details["folder_path"] for r in records]
    assert r"E:\backup" in paths
    backup = next(r for r in records if r.details["folder_path"] == r"E:\backup")
    assert backup.flagged
    assert any("drive E:" in r for r in backup.flag_reasons)


def test_shellbags_unknown_item_partial_path(tmp_path):
    builder = HiveBuilder()
    bagmru = r"Software\Microsoft\Windows\Shell\BagMRU"
    builder.set_value(bagmru, "0", REG_BINARY, struct.pack("<HB", 8, 0x99) + b"\x00" * 5)
    builder.add_key(bagmru + r"\0")
    path = tmp_path / "USRCLASS.DAT"
    path.write_bytes(builder.build())
    records = parse_shellbags_hive(path)
    # Unknown segment cannot be reconstructed; no crash, no fake path.
    assert records == []


# ----------------------------------------------------------------------
# $MFT
# ----------------------------------------------------------------------

def _resident_attr(attr_type: int, value: bytes, attr_id: int = 0) -> bytes:
    length = 24 + len(value)
    length = (length + 7) & ~7
    attr = bytearray(length)
    struct.pack_into("<II", attr, 0, attr_type, length)
    struct.pack_into("<H", attr, 14, attr_id)
    struct.pack_into("<I", attr, 16, len(value))
    struct.pack_into("<H", attr, 20, 24)
    attr[24:24 + len(value)] = value
    return bytes(attr)


def _si_value(creation: datetime) -> bytes:
    ft = datetime_to_filetime(creation)
    return struct.pack("<QQQQI", ft, ft, ft, ft, 0x20) + b"\x00" * 36


def _fn_value(name: str, parent: int, creation: datetime, size: int) -> bytes:
    ft = datetime_to_filetime(creation)
    value = bytearray(66)
    value[0:6] = parent.to_bytes(6, "little")
    struct.pack_into("<QQQQ", value, 8, ft, ft, ft, ft)
    struct.pack_into("<Q", value, 40, size)   # allocated
    struct.pack_into("<Q", value, 48, size)   # real size
    value[64] = len(name)
    value[65] = 1  # Win32 namespace
    return bytes(value) + name.encode("utf-16-le")


def _file_record(number: int, name: str, parent: int, si: datetime,
                 fn: datetime, in_use: bool = True, is_dir: bool = False,
                 size: int = 1234, corrupt_fixup: bool = False) -> bytes:
    attrs = (
        _resident_attr(0x10, _si_value(si), 0)
        + _resident_attr(0x30, _fn_value(name, parent, fn, size), 1)
        + struct.pack("<II", 0xFFFFFFFF, 8)
    )
    record = bytearray(1024)
    record[0:4] = b"FILE"
    usa_offset = 48
    struct.pack_into("<HH", record, 4, usa_offset, 3)  # USN + 2 sectors
    struct.pack_into("<H", record, 16, 1)              # sequence
    struct.pack_into("<H", record, 18, 1)              # link count
    first_attr = 56
    struct.pack_into("<H", record, 20, first_attr)
    struct.pack_into("<H", record, 22, (1 if in_use else 0) | (2 if is_dir else 0))
    struct.pack_into("<I", record, 24, first_attr + len(attrs))
    struct.pack_into("<I", record, 28, 1024)
    struct.pack_into("<I", record, 44, number)
    record[first_attr:first_attr + len(attrs)] = attrs
    # USA fixup: save sector trailers, stamp USN over them.
    usn = b"\x2a\x00"
    record[usa_offset:usa_offset + 2] = usn
    for sector in range(2):
        trailer = (sector + 1) * 512 - 2
        record[usa_offset + 2 + sector * 2: usa_offset + 4 + sector * 2] = (
            record[trailer:trailer + 2]
        )
        record[trailer:trailer + 2] = usn if not corrupt_fixup else b"\x99\x99"
    return bytes(record)


def test_mft_parse_paths_flags_and_fixup(tmp_path):
    precise = datetime(2026, 12, 18, 23, 29, 0, 123456, tzinfo=UTC)
    backdated = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
    fn_time = datetime(2026, 12, 18, 23, 41, 0, 654321, tzinfo=UTC)
    data = b"".join([
        _file_record(5, ".", 5, precise, precise, is_dir=True),
        _file_record(6, "Downloads", 5, precise, precise, is_dir=True),
        _file_record(7, "INVOICE_VIEWER.EXE", 6, precise, precise),
        _file_record(8, "old_tool.exe", 6, precise, precise, in_use=False),
        _file_record(9, "updater.exe", 6, backdated, fn_time),
        _file_record(10, "broken.exe", 6, precise, precise, corrupt_fixup=True),
    ])
    path = tmp_path / "$MFT"
    path.write_bytes(data)

    records = parse_mft_file(path)
    names = {r.details["file_name"]: r for r in records}
    assert "broken.exe" not in names  # fixup failure skipped, not fatal
    invoice = names["INVOICE_VIEWER.EXE"]
    assert invoice.details["full_path"] == r"\Downloads\INVOICE_VIEWER.EXE"
    assert invoice.details["fixup_failures_in_file"] == 1
    assert invoice.flagged
    assert names["old_tool.exe"].details["in_use"] is False
    assert any("Deleted executable" in r
               for r in names["old_tool.exe"].flag_reasons)
    updater = names["updater.exe"]
    assert abs((updater.timestamp - fn_time).total_seconds()) < 0.001
    assert sum("timestomping" in r for r in updater.flag_reasons) == 2
    assert not names["Downloads"].flagged


def test_mft_rejects_garbage(tmp_path):
    path = tmp_path / "$MFT"
    path.write_bytes(b"NOPE" + b"\x00" * 2048)
    with pytest.raises(MftError):
        parse_mft_file(path)


# ----------------------------------------------------------------------
# Windows Timeline
# ----------------------------------------------------------------------

def _activities_db(path, wal: bool = False):
    conn = sqlite3.connect(str(path))
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE Activity (Id TEXT, AppId TEXT, ActivityType INTEGER,"
        " StartTime INTEGER, EndTime INTEGER, LastModifiedTime INTEGER,"
        " Payload TEXT)"
    )
    start = int(WHEN.timestamp())
    conn.execute(
        "INSERT INTO Activity VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "a1",
            json.dumps([{"platform": "windows_win32",
                         "application": r"C:\Windows\explorer.exe"}]),
            16, start, start + 60, start,
            json.dumps({
                "appDisplayName": "Windows Explorer",
                "displayText": "client_data_2026.zip",
                "contentUri": "file:///C:/Users/a.khan/Downloads/client_data_2026.zip",
            }),
        ),
    )
    conn.execute(
        "INSERT INTO Activity VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "a2",
            json.dumps([{"platform": "windows_win32",
                         "application": r"C:\Program Files\OUTLOOK.EXE"}]),
            5, start - 3600, start - 3500, start - 3500,
            json.dumps({"appDisplayName": "Outlook", "displayText": "Inbox"}),
        ),
    )
    conn.commit()
    return conn


def test_win_timeline_parse_and_flag(tmp_path):
    path = tmp_path / "ActivitiesCache.db"
    _activities_db(path).close()
    records = parse_activities_cache(path)
    assert len(records) == 2
    archive = next(r for r in records if "client_data" in r.title)
    assert archive.details["file_path"] == (
        r"C:\Users\a.khan\Downloads\client_data_2026.zip"
    )
    assert archive.flagged
    outlook = next(r for r in records if "Outlook" in r.title)
    assert not outlook.flagged


def test_win_timeline_wal_copy_on_read(tmp_path):
    path = tmp_path / "ActivitiesCache.db"
    conn = _activities_db(path, wal=True)  # left open: WAL not checkpointed
    try:
        assert (tmp_path / "ActivitiesCache.db-wal").exists()
        records = parse_activities_cache(path)
        assert len(records) == 2
    finally:
        conn.close()


def test_win_timeline_rejects_non_sqlite(tmp_path):
    path = tmp_path / "ActivitiesCache.db"
    path.write_bytes(b"not a database at all")
    with pytest.raises(WinTimelineError):
        parse_activities_cache(path)


# ----------------------------------------------------------------------
# JSON import dispatch for the six new shapes
# ----------------------------------------------------------------------

@pytest.mark.parametrize(
    "entry,expected_type",
    [
        ({"timestamp": "2026-12-18T23:48:00+00:00",
          "original_path": r"C:\Users\a.khan\Documents\x.zip",
          "file_size": 10}, "recyclebin"),
        ({"timestamp": "2026-12-18T23:31:00+00:00",
          "executable_path": r"C:\Users\a.khan\Downloads\x.exe",
          "executed": True}, "shimcache"),
        ({"timestamp": "2026-12-18T23:31:00+00:00",
          "full_path": r"C:\Users\a.khan\Downloads\x.exe",
          "sha1": "a" * 40, "publisher": ""}, "amcache"),
        ({"timestamp": "2026-12-18T23:33:00+00:00",
          "folder_path": r"E:\backup"}, "shellbags"),
        ({"timestamp": "2026-12-18T23:29:00+00:00",
          "file_name": "x.exe", "record_number": 42,
          "full_path": r"\Users\a.khan\Downloads\x.exe",
          "in_use": True}, "mft"),
        ({"timestamp": "2026-12-18T23:34:00+00:00",
          "activity_type": 16, "app_name": "Explorer",
          "content_uri": "file:///C:/Users/a.khan/Downloads/x.zip"},
         "win_timeline"),
    ],
)
def test_json_import_dispatch(tmp_path, entry, expected_type):
    path = tmp_path / "import.json"
    path.write_text(json.dumps([entry]), encoding="utf-8")
    records = detect_and_parse(path)
    assert len(records) == 1
    assert records[0].source_type == expected_type
    assert records[0].flagged  # every sample entry above is suspicious
