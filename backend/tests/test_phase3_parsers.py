"""Phase 3 parser tests: Jump Lists, Registry, MAM Prefetch, Xpress codec."""

from __future__ import annotations

import codecs
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.common import datetime_to_filetime
from app.parsers.jumplist import (
    JumpListError,
    parse_automatic_destinations,
    parse_custom_destinations,
    parse_jumplist_json,
)
from app.parsers.prefetch import parse_prefetch
from app.parsers.registry import (
    RegistryParseError,
    parse_registry_hive,
    parse_registry_json,
)
from app.parsers.xpress import (
    XpressError,
    compress_xpress_huffman,
    decompress_xpress_huffman,
)
from app.sample import write_lnk, write_prefetch
from hive_fixture import HiveBuilder


def dt(hour: int, minute: int) -> datetime:
    return datetime(2026, 12, 18, hour, minute, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Xpress Huffman codec + MAM Prefetch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b"A",
        b"hello hello hello world",
        b"a" * 100_000,  # long matches -> length escape ladder
        bytes(range(256)) * 40,
        b"The quick brown fox jumps over the lazy dog. " * 4500,  # multi-block
        bytes((i * 37) % 256 for i in range(70_000)),  # crosses 64K block edge
    ],
)
def test_xpress_round_trip(data):
    compressed = compress_xpress_huffman(data)
    assert decompress_xpress_huffman(compressed, len(data)) == data


def test_xpress_rejects_corrupt_streams():
    with pytest.raises(XpressError):
        decompress_xpress_huffman(b"", 100)
    with pytest.raises(XpressError):
        decompress_xpress_huffman(b"\x00" * 300, 100)  # incomplete Huffman code
    with pytest.raises(XpressError):
        decompress_xpress_huffman(b"\xff" * 300, 100)


def test_mam_prefetch_decompresses_and_parses(tmp_path):
    """Build a MAM file whose payload is a known uncompressed Prefetch."""
    plain_path = write_prefetch(
        tmp_path / "INVOICE_VIEWER.EXE-9C8D7E6F.pf",
        "INVOICE_VIEWER.EXE",
        run_count=1,
        last_run_times=[dt(23, 31)],
        referenced_paths=[r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE"],
    )
    payload = plain_path.read_bytes()
    mam_path = tmp_path / "INVOICE_VIEWER.EXE-9C8D7E6F-mam.pf"
    mam_path.write_bytes(
        b"MAM\x04" + struct.pack("<I", len(payload)) + compress_xpress_huffman(payload)
    )

    record = parse_prefetch(mam_path)
    assert record.details["compressed"] is True
    assert record.details["executable"] == "INVOICE_VIEWER.EXE"
    assert record.details["run_count"] == 1
    assert record.timestamp == dt(23, 31)
    assert record.flagged  # Downloads execution path


# ---------------------------------------------------------------------------
# Jump Lists
# ---------------------------------------------------------------------------


def _lnk_bytes(tmp_path: Path, name: str, target: str, when: datetime, **kw) -> bytes:
    path = write_lnk(
        tmp_path / name,
        target,
        creation=when,
        access=when,
        write=when,
        target_size=1234,
        **kw,
    )
    return path.read_bytes()


def _destlist(entries: list[tuple[int, str, datetime, bool]]) -> bytes:
    """DestList v3 stream: (entry_number, path, modified, pinned)."""
    out = struct.pack("<II", 3, len(entries)) + b"\x00" * 24
    for entry_number, path, modified, pinned in entries:
        entry = bytearray(130 + len(path) * 2 + 4)
        hostname = b"WS-FINANCE-07"
        entry[72 : 72 + len(hostname)] = hostname
        struct.pack_into("<I", entry, 88, entry_number)
        struct.pack_into("<Q", entry, 100, datetime_to_filetime(modified))
        struct.pack_into("<i", entry, 108, 0 if pinned else -1)
        struct.pack_into("<H", entry, 128, len(path))
        entry[130 : 130 + len(path) * 2] = path.encode("utf-16-le")
        out += entry
    return bytes(out)


def _write_cfb(path: Path, streams: dict[str, bytes]) -> Path:
    """Minimal OLE/CFB writer (streams padded to >=4096 to avoid miniFAT)."""
    sector_size = 512
    names = list(streams)
    padded = {
        name: data + b"\x00" * (max(4096, len(data)) - len(data))
        for name, data in streams.items()
    }
    # Layout: stream sectors..., directory sector, FAT sector.
    sector_id = 0
    stream_sectors: dict[str, tuple[int, int]] = {}
    body = bytearray()
    for name in names:
        count = (len(padded[name]) + sector_size - 1) // sector_size
        stream_sectors[name] = (sector_id, count)
        body += padded[name].ljust(count * sector_size, b"\x00")
        sector_id += count
    dir_sector = sector_id
    sector_id += 1
    fat_sector = sector_id
    sector_id += 1
    total_sectors = sector_id

    def dir_entry(name, obj_type, left, right, child, start, size):
        entry = bytearray(128)
        encoded = (name + "\x00").encode("utf-16-le")
        entry[: len(encoded)] = encoded
        struct.pack_into("<H", entry, 64, len(encoded))
        entry[66] = obj_type
        entry[67] = 1
        struct.pack_into("<III", entry, 68, left, right, child)
        struct.pack_into("<I", entry, 116, start)
        struct.pack_into("<Q", entry, 120, size)
        return bytes(entry)

    no_stream = 0xFFFFFFFF
    directory = dir_entry("Root Entry", 5, no_stream, no_stream, 1, no_stream, 0)
    for index, name in enumerate(names):
        start, _ = stream_sectors[name]
        right = index + 2 if index + 2 <= len(names) else no_stream
        directory += dir_entry(
            name, 2, no_stream, right, no_stream, start, len(padded[name])
        )
    directory = directory.ljust(sector_size, b"\x00")
    body += directory

    fat = [0xFFFFFFFF] * (sector_size // 4)
    for name in names:
        start, count = stream_sectors[name]
        for i in range(count):
            fat[start + i] = start + i + 1 if i + 1 < count else 0xFFFFFFFE
    fat[dir_sector] = 0xFFFFFFFE
    fat[fat_sector] = 0xFFFFFFFD
    body += struct.pack(f"<{len(fat)}I", *fat)

    header = bytearray(sector_size)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 40, 0)  # directory sectors (v3)
    struct.pack_into("<I", header, 44, 1)  # FAT sectors
    struct.pack_into("<I", header, 48, dir_sector)
    struct.pack_into("<I", header, 56, 4096)  # mini stream cutoff
    struct.pack_into("<I", header, 60, 0xFFFFFFFE)  # first miniFAT
    struct.pack_into("<I", header, 64, 0)
    struct.pack_into("<I", header, 68, 0xFFFFFFFE)  # first DIFAT
    struct.pack_into("<I", header, 72, 0)
    struct.pack_into("<I", header, 76, fat_sector)
    for i in range(1, 109):
        struct.pack_into("<I", header, 76 + 4 * i, 0xFFFFFFFF)

    path.write_bytes(bytes(header) + bytes(body))
    return path


def test_automatic_destinations(tmp_path):
    budget = r"C:\Users\a.khan\Documents\Q4_Budget_Report.xlsx"
    archive = r"E:\backup\client_data_2026.zip"
    streams = {
        "1": _lnk_bytes(tmp_path, "a.lnk", budget, dt(13, 30)),
        "2": _lnk_bytes(
            tmp_path, "b.lnk", archive, dt(23, 35),
            drive_type=2, volume_label="USB BACKUP",
        ),
        "DestList": _destlist(
            [
                (1, budget, dt(13, 30), False),
                (2, archive, dt(23, 35), False),
                (3, r"C:\Users\a.khan\Documents\notes.txt", dt(14, 0), True),
            ]
        ),
    }
    path = _write_cfb(tmp_path / "1b4dd67f29cb1962.automaticDestinations-ms", streams)

    records = parse_automatic_destinations(path)
    assert len(records) == 3  # two LNK streams + one DestList-only entry
    by_entry = {r.details["entry_number"]: r for r in records}

    first = by_entry[1]
    assert first.source_type == "jumplist"
    assert first.details["target_path"] == budget
    assert first.details["app_name"] == "Windows Explorer"
    assert first.details["hostname"] == "WS-FINANCE-07"
    assert first.details["pinned"] is False
    assert not first.flagged

    second = by_entry[2]
    assert second.flagged  # removable media
    assert any("removable" in reason for reason in second.flag_reasons)

    third = by_entry[3]
    assert third.details["lnk_stream_missing"] is True
    assert third.details["pinned"] is True
    assert third.timestamp == dt(14, 0)


def test_automatic_destinations_rejects_non_ole(tmp_path):
    path = tmp_path / "1b4dd67f29cb1962.automaticDestinations-ms"
    path.write_bytes(b"not a compound file" * 10)
    with pytest.raises(JumpListError):
        parse_automatic_destinations(path)


def test_custom_destinations(tmp_path):
    lnk = _lnk_bytes(
        tmp_path, "c.lnk", r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE", dt(23, 37)
    )
    footer = struct.pack("<I", 0xBABFFBAB)
    path = tmp_path / "9c7cc86c384b57b5.customDestinations-ms"
    path.write_bytes(lnk + footer)

    records = parse_custom_destinations(path)
    assert len(records) == 1
    assert records[0].source_type == "jumplist"
    assert records[0].details["custom_destinations"] is True
    assert records[0].flagged  # Downloads target


def test_jumplist_json_import(tmp_path):
    path = tmp_path / "jumplist_events.json"
    path.write_text(
        json.dumps(
            [
                {
                    "timestamp": dt(23, 35).isoformat(),
                    "target_path": r"E:\backup\client_data_2026.zip",
                    "app_id": "1b4dd67f29cb1962",
                    "drive_type": "Removable",
                    "volume_label": "USB BACKUP",
                }
            ]
        )
    )
    records = parse_jumplist_json(path)
    assert len(records) == 1
    assert records[0].flagged
    assert records[0].details["app_name"] == "Windows Explorer"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def _ntuser_hive(path: Path) -> Path:
    builder = HiveBuilder()
    ua = (
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        r"\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count"
    )
    program = r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE"
    value = bytearray(72)
    struct.pack_into("<I", value, 4, 1)  # run count
    struct.pack_into("<Q", value, 60, datetime_to_filetime(dt(23, 31)))
    builder.set_value(ua, codecs.encode(program, "rot_13"), 3, bytes(value))

    command = r"C:\Users\a.khan\AppData\Roaming\InvoiceUpdate\updater.exe"
    builder.set_value(
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "InvoiceUpdate",
        1,
        (command + "\x00").encode("utf-16-le"),
        ts=dt(23, 41),
    )
    recent = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
    builder.set_value(
        recent, "0", 3,
        "INVOICE_VIEWER.EXE".encode("utf-16-le") + b"\x00\x00\x00\x00",
        ts=dt(23, 37),
    )
    builder.set_value(
        recent, "MRUListEx", 3, struct.pack("<II", 0, 0xFFFFFFFF), ts=dt(23, 37)
    )
    path.write_bytes(builder.build())
    return path


def _system_hive(path: Path) -> Path:
    builder = HiveBuilder()
    builder.set_value("Select", "Current", 4, struct.pack("<I", 1))
    usb = (
        r"ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00"
        r"\4C530001230919115237"
    )
    builder.set_value(
        usb, "FriendlyName", 1,
        ("SanDisk Ultra USB 3.0\x00").encode("utf-16-le"),
        ts=dt(23, 22),
    )
    path.write_bytes(builder.build())
    return path


def test_registry_hive_ntuser(tmp_path):
    records = parse_registry_hive(_ntuser_hive(tmp_path / "NTUSER.DAT"))
    by_category = {r.details["category"]: r for r in records}
    assert set(by_category) == {"userassist", "run_key", "recent_doc"}

    userassist = by_category["userassist"]
    assert userassist.details["program_path"].endswith("INVOICE_VIEWER.EXE")
    assert userassist.details["run_count"] == 1
    assert userassist.timestamp == dt(23, 31)

    run_key = by_category["run_key"]
    assert run_key.flagged  # AppData autostart
    assert "persistence" in run_key.flag_reasons[0]

    recent = by_category["recent_doc"]
    assert recent.details["filename"] == "INVOICE_VIEWER.EXE"
    assert recent.flagged  # executable in RecentDocs


def test_registry_hive_system_usbstor(tmp_path):
    records = parse_registry_hive(_system_hive(tmp_path / "SYSTEM"))
    assert len(records) == 1
    usb = records[0]
    assert usb.details["category"] == "usb"
    assert usb.details["device_name"] == "SanDisk Ultra USB 3.0"
    assert usb.details["serial"] == "4C530001230919115237"
    assert usb.timestamp == dt(23, 22)
    assert usb.flagged


def test_registry_hive_rejects_non_hive(tmp_path):
    path = tmp_path / "NTUSER.DAT"
    path.write_bytes(b"definitely not a hive" * 10)
    with pytest.raises(RegistryParseError):
        parse_registry_hive(path)


def test_registry_json_import(tmp_path):
    path = tmp_path / "registry_events.json"
    path.write_text(
        json.dumps(
            [
                {
                    "timestamp": dt(23, 22).isoformat(),
                    "category": "usb",
                    "device_name": "SanDisk Ultra USB 3.0",
                    "serial": "4C530001230919115237",
                },
                {
                    "timestamp": dt(23, 41).isoformat(),
                    "category": "run_key",
                    "value_name": "InvoiceUpdate",
                    "command": r"C:\Users\a.khan\AppData\Roaming\InvoiceUpdate\updater.exe",
                },
                {
                    "timestamp": dt(9, 40).isoformat(),
                    "category": "userassist",
                    "program_path": r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
                    "run_count": 142,
                },
            ]
        )
    )
    records = parse_registry_json(path)
    assert len(records) == 3
    assert [r.flagged for r in records] == [True, True, False]
