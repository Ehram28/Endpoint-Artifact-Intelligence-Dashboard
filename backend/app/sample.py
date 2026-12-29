"""Sample data generator: one coherent fake investigation scenario.

Storyline (fictional): user ``a.khan`` on host ``WS-FINANCE-07`` works a
normal Friday, logs off, then late at night there is a failed-logon burst
from an external IP, a successful RDP logon, visits to file-sharing/paste
sites, a suspicious executable run from Downloads, and a shortcut to a
removable USB drive — the classic shape of an after-hours intrusion with
possible data staging. Phase 3 adds registry + Jump List corroboration:
a USB mass-storage device connected minutes before the staging, a
UserAssist record of the suspicious execution, a RecentDocs entry, a
Run-key persistence entry pointing into AppData, and Jump List entries
for the budget report (daytime) and the staged archive (late night).
Phase 4 adds $MFT file-creation records (including a timestomped
persistence binary), ShimCache + Amcache execution corroboration,
ShellBags browsing of the USB folder, a Windows Timeline file-open,
and a Recycle Bin deletion of the staged archive (cleanup).
Phase 5 loads the scenario into its own case and seeds three sample
IOCs (attacker IP, file-sharing domain, the Amcache SHA1); the IP IOC
also matches the successful RDP logon, special-privilege logon and
logoff from that address, so totals are 40 artifacts, 23 flagged
(20 by rules, 3 more by IOC match).

The writers below produce *valid* uncompressed Prefetch files, Shell
Links and a Chrome History database that the real parsers read, so the
sample set exercises the full pipeline on any OS.
"""

from __future__ import annotations

import json
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path

from .common import datetime_to_chrome_time, datetime_to_filetime
from .db import SAMPLE_CASE_NAME, ArtifactStore
from .ingest import ingest_path

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_data"

USER = "a.khan"
HOST = "WS-FINANCE-07"
EXTERNAL_IP = "185.220.101.47"

SAMPLE_CASE_DESCRIPTION = (
    "Built-in fictional investigation: after-hours intrusion on "
    "WS-FINANCE-07 (user a.khan), 18 Dec 2026."
)

# Sample IOCs seeded with the scenario (Phase 5), labelled as sample.
# The SHA1 is the INVOICE_VIEWER.EXE hash recorded by the Amcache entry.
SAMPLE_IOCS = [
    {
        "type": "ip",
        "value": EXTERNAL_IP,
        "label": "Sample IOC - external source IP (logon burst + RDP)",
    },
    {
        # File-sharing domain from the browser-history storyline.
        "type": "domain",
        "value": "mega" + ".nz",
        "label": "Sample IOC - file-sharing domain used for staging",
    },
    {
        "type": "sha1",
        "value": "7c4a8d09ca3762af61e59520943dc26494f8941b",
        "label": "Sample IOC - INVOICE_VIEWER.EXE SHA1 (from Amcache)",
    },
]


def _dt(hour: int, minute: int, day: int = 18) -> datetime:
    """Scenario clock: Friday 18 Dec 2026, UTC."""
    return datetime(2026, 12, day, hour, minute, tzinfo=timezone.utc)


# ----------------------------------------------------------------------
# Writers (valid file structures the parsers consume)
# ----------------------------------------------------------------------

def write_prefetch(
    path: Path,
    exe_name: str,
    run_count: int,
    last_run_times: list[datetime],
    referenced_paths: list[str],
    version: int = 30,
) -> Path:
    """Write a valid uncompressed Prefetch file."""
    strings_blob = b"".join(
        p.encode("utf-16-le") + b"\x00\x00" for p in referenced_paths
    ) + b"\x00\x00"
    strings_offset = 0x100
    file_size = strings_offset + len(strings_blob)

    buf = bytearray(file_size)
    struct.pack_into("<I", buf, 0x00, version)
    buf[0x04:0x08] = b"SCCA"
    struct.pack_into("<I", buf, 0x0C, file_size)
    name_bytes = exe_name.encode("utf-16-le")[:58]
    buf[0x10 : 0x10 + len(name_bytes)] = name_bytes
    struct.pack_into("<I", buf, 0x4C, 0x1A2B3C4D)  # prefetch hash (sample value)
    # File information: filename-strings location lives at 0x64/0x68.
    struct.pack_into("<I", buf, 0x64, strings_offset)
    struct.pack_into("<I", buf, 0x68, len(strings_blob))

    if version == 17:
        struct.pack_into("<Q", buf, 0x78, datetime_to_filetime(last_run_times[0]))
        struct.pack_into("<I", buf, 0x90, run_count)
    elif version == 23:
        struct.pack_into("<Q", buf, 0x80, datetime_to_filetime(last_run_times[0]))
        struct.pack_into("<I", buf, 0x98, run_count)
    else:  # 26 / 30 / 31: eight last-run slots
        for i, run_time in enumerate(last_run_times[:8]):
            struct.pack_into("<Q", buf, 0x80 + 8 * i, datetime_to_filetime(run_time))
        struct.pack_into("<I", buf, 0xD0, run_count)

    buf[strings_offset : strings_offset + len(strings_blob)] = strings_blob
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return path


def write_lnk(
    path: Path,
    target_path: str,
    creation: datetime,
    access: datetime,
    write: datetime,
    target_size: int,
    drive_type: int = 3,
    volume_label: str = "Windows",
    volume_serial: int = 0x5A3F19C2,
    working_directory: str | None = None,
) -> Path:
    """Write a valid Shell Link (.lnk) file with LinkInfo + volume info."""
    flags = 0x02 | 0x80  # HasLinkInfo | IsUnicode
    if working_directory:
        flags |= 0x10  # HasWorkingDir

    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0x00, 0x4C)
    header[0x04:0x14] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 0x14, flags)
    struct.pack_into("<I", header, 0x18, 0x20)  # FILE_ATTRIBUTE_ARCHIVE
    struct.pack_into("<Q", header, 0x1C, datetime_to_filetime(creation))
    struct.pack_into("<Q", header, 0x24, datetime_to_filetime(access))
    struct.pack_into("<Q", header, 0x2C, datetime_to_filetime(write))
    struct.pack_into("<I", header, 0x34, target_size)
    struct.pack_into("<I", header, 0x3C, 1)  # SW_SHOWNORMAL

    # VolumeID block
    label_bytes = volume_label.encode("cp1252") + b"\x00"
    volume = bytearray(0x10 + len(label_bytes))
    struct.pack_into("<I", volume, 0x00, len(volume))
    struct.pack_into("<I", volume, 0x04, drive_type)
    struct.pack_into("<I", volume, 0x08, volume_serial)
    struct.pack_into("<I", volume, 0x0C, 0x10)  # label offset (ANSI)
    volume[0x10:] = label_bytes

    # LinkInfo: 0x24-byte header, then VolumeID, ANSI path, ANSI suffix,
    # UTF-16 path, UTF-16 suffix.
    ansi_path = target_path.encode("cp1252") + b"\x00"
    ansi_suffix = b"\x00"
    wide_path = target_path.encode("utf-16-le") + b"\x00\x00"
    wide_suffix = b"\x00\x00"
    header_size = 0x24
    volume_offset = header_size
    ansi_path_offset = volume_offset + len(volume)
    ansi_suffix_offset = ansi_path_offset + len(ansi_path)
    wide_path_offset = ansi_suffix_offset + len(ansi_suffix)
    wide_suffix_offset = wide_path_offset + len(wide_path)
    link_info_size = wide_suffix_offset + len(wide_suffix)

    link_info = bytearray(link_info_size)
    struct.pack_into("<I", link_info, 0x00, link_info_size)
    struct.pack_into("<I", link_info, 0x04, header_size)
    struct.pack_into("<I", link_info, 0x08, 0x01)  # VolumeIDAndLocalBasePath
    struct.pack_into("<I", link_info, 0x0C, volume_offset)
    struct.pack_into("<I", link_info, 0x10, ansi_path_offset)
    struct.pack_into("<I", link_info, 0x14, 0)  # no network link
    struct.pack_into("<I", link_info, 0x18, ansi_suffix_offset)
    struct.pack_into("<I", link_info, 0x1C, wide_path_offset)
    struct.pack_into("<I", link_info, 0x20, wide_suffix_offset)
    link_info[volume_offset : volume_offset + len(volume)] = volume
    link_info[ansi_path_offset : ansi_path_offset + len(ansi_path)] = ansi_path
    link_info[ansi_suffix_offset : ansi_suffix_offset + len(ansi_suffix)] = ansi_suffix
    link_info[wide_path_offset : wide_path_offset + len(wide_path)] = wide_path
    link_info[wide_suffix_offset : wide_suffix_offset + len(wide_suffix)] = wide_suffix

    string_data = b""
    if working_directory:
        encoded = working_directory.encode("utf-16-le")
        string_data = struct.pack("<H", len(working_directory)) + encoded

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(header) + bytes(link_info) + string_data)
    return path


def write_browser_history(path: Path, visits: list[dict]) -> Path:
    """Write a Chrome-style History SQLite database."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(
            """
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url LONGVARCHAR,
                title LONGVARCHAR,
                visit_count INTEGER DEFAULT 0 NOT NULL,
                typed_count INTEGER DEFAULT 0 NOT NULL,
                last_visit_time INTEGER NOT NULL,
                hidden INTEGER DEFAULT 0 NOT NULL
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER DEFAULT 0 NOT NULL
            );
            """
        )
        for visit in visits:
            chrome_time = datetime_to_chrome_time(visit["visited_at"])
            cursor = conn.execute(
                "INSERT INTO urls (url, title, visit_count, typed_count,"
                " last_visit_time, hidden) VALUES (?, ?, ?, 0, ?, 0)",
                (visit["url"], visit["title"], visit["visit_count"], chrome_time),
            )
            conn.execute(
                "INSERT INTO visits (url, visit_time, from_visit, transition)"
                " VALUES (?, ?, 0, 0)",
                (cursor.lastrowid, chrome_time),
            )
        conn.commit()
    finally:
        conn.close()
    return path


# ----------------------------------------------------------------------
# Scenario
# ----------------------------------------------------------------------

def _binary_sample_writers(base_dir: Path) -> list:
    """(path, writer) pairs for the binary sample evidence files.

    The writers are deterministic, so regenerating a missing file
    reproduces identical records (dedupe hashes stay stable). This
    matters on a fresh clone / container deploy, where only the JSON
    sample sets are present and the binaries must be rebuilt.
    """
    office = r"C:\Program Files\Microsoft Office\root\Office16"
    system32 = r"C:\Windows\System32"
    prefetch = base_dir / "Prefetch"
    recent = base_dir / "Recent"
    return [
        # --- Prefetch: two normal apps + one suspicious download run
        (
            prefetch / "OUTLOOK.EXE-1A2B3C4D.pf",
            lambda: write_prefetch(
                prefetch / "OUTLOOK.EXE-1A2B3C4D.pf",
                "OUTLOOK.EXE",
                run_count=142,
                last_run_times=[_dt(9, 40), _dt(9, 5, day=17),
                                _dt(9, 12, day=16)],
                referenced_paths=[rf"{office}\OUTLOOK.EXE",
                                  rf"{system32}\NTDLL.DLL",
                                  rf"{system32}\KERNEL32.DLL"],
            ),
        ),
        (
            prefetch / "EXCEL.EXE-5E6F7A8B.pf",
            lambda: write_prefetch(
                prefetch / "EXCEL.EXE-5E6F7A8B.pf",
                "EXCEL.EXE",
                run_count=87,
                last_run_times=[_dt(11, 5), _dt(14, 22, day=17)],
                referenced_paths=[rf"{office}\EXCEL.EXE",
                                  rf"{system32}\NTDLL.DLL"],
            ),
        ),
        (
            prefetch / "INVOICE_VIEWER.EXE-9C8D7E6F.pf",
            lambda: write_prefetch(
                prefetch / "INVOICE_VIEWER.EXE-9C8D7E6F.pf",
                "INVOICE_VIEWER.EXE",
                run_count=1,
                last_run_times=[_dt(23, 31)],
                referenced_paths=[
                    rf"C:\Users\{USER}\Downloads\INVOICE_VIEWER.EXE",
                    rf"{system32}\NTDLL.DLL",
                    rf"C:\Users\{USER}\AppData\Local\Temp\update_cache.dll",
                ],
            ),
        ),
        # --- Shortcuts: normal document, USB target, Downloads exe
        (
            recent / "Q4_Budget_Report.lnk",
            lambda: write_lnk(
                recent / "Q4_Budget_Report.lnk",
                rf"C:\Users\{USER}\Documents\Q4_Budget_Report.xlsx",
                creation=_dt(13, 30), access=_dt(13, 30), write=_dt(13, 28),
                target_size=248_120, drive_type=3, volume_label="Windows",
                working_directory=rf"C:\Users\{USER}\Documents",
            ),
        ),
        (
            recent / "client_data_2026.lnk",
            lambda: write_lnk(
                recent / "client_data_2026.lnk",
                r"E:\backup\client_data_2026.zip",
                creation=_dt(23, 35), access=_dt(23, 35), write=_dt(23, 34),
                target_size=84_221_952, drive_type=2,
                volume_label="USB BACKUP",
                volume_serial=0x77AA10FE,
            ),
        ),
        (
            recent / "INVOICE_VIEWER.lnk",
            lambda: write_lnk(
                recent / "INVOICE_VIEWER.lnk",
                rf"C:\Users\{USER}\Downloads\INVOICE_VIEWER.EXE",
                creation=_dt(23, 37), access=_dt(23, 37), write=_dt(23, 30),
                target_size=1_204_224, drive_type=3, volume_label="Windows",
                working_directory=rf"C:\Users\{USER}\Downloads",
            ),
        ),
        # --- Browser history: normal work + late-night file-sharing
        (
            base_dir / "History",
            lambda: write_browser_history(
                base_dir / "History",
                [
                    {"url": "https://intranet.example-corp.local/dashboard",
                     "title": "Finance Dashboard", "visit_count": 14,
                     "visited_at": _dt(9, 15)},
                    {"url": "https://www.bbc.com/news",
                     "title": "BBC News", "visit_count": 3,
                     "visited_at": _dt(10, 22)},
                    {"url": "https://learn.microsoft.com/en-us/windows/security/",
                     "title": "Windows security documentation",
                     "visit_count": 2, "visited_at": _dt(15, 45)},
                    {"url": "https://mega.nz/folder/sample-archive",
                     "title": "MEGA", "visit_count": 1,
                     "visited_at": _dt(23, 24)},
                    {"url": "https://pastebin.com/raw/sample-notes",
                     "title": "Pastebin", "visit_count": 1,
                     "visited_at": _dt(23, 26)},
                ],
            ),
        ),
    ]


def generate_sample_data(base_dir: Path = SAMPLE_DIR, force: bool = False) -> Path:
    """Generate the sample evidence set under *base_dir*.

    Existing files are kept (so re-loading never duplicates records)
    unless *force* is set. Missing files — including the binary
    Prefetch/LNK/History set, which is not in version control — are
    always regenerated, so a fresh clone or container deploy still
    produces the full scenario.
    """
    marker = base_dir / "logon_events.json"
    json_sets = {
        "registry_events.json": _registry_events,
        "jumplist_events.json": _jumplist_events,
        "recyclebin_events.json": _recyclebin_events,
        "shimcache_events.json": _shimcache_events,
        "amcache_events.json": _amcache_events,
        "shellbags_events.json": _shellbags_events,
        "mft_events.json": _mft_events,
        "win_timeline_events.json": _win_timeline_events,
    }
    base_dir.mkdir(parents=True, exist_ok=True)
    if marker.exists() and not force:
        # Earlier sample already generated: keep existing files byte-
        # for-byte (dedupe hashes stay stable), only add missing sets
        # and missing binary evidence files.
        for filename, builder in json_sets.items():
            target = base_dir / filename
            if not target.exists():
                target.write_text(
                    json.dumps(builder(), indent=2), encoding="utf-8"
                )
        for path, writer in _binary_sample_writers(base_dir):
            if not path.exists():
                writer()
        return base_dir

    for _path, writer in _binary_sample_writers(base_dir):
        writer()

    # --- Logon events: normal day, then after-hours burst + RDP success
    def event(event_id, hour, minute, logon_type, ip):
        return {
            "event_id": event_id,
            "timestamp": _dt(hour, minute).isoformat(),
            "target_user": USER,
            "ip_address": ip,
            "logon_type": logon_type,
            "workstation": HOST,
        }

    events = [
        event(4624, 8, 57, 2, "-"),               # morning console logon
        event(4634, 17, 58, 2, "-"),              # end-of-day logoff
        event(4625, 23, 14, 10, EXTERNAL_IP),     # failed-logon burst ...
        event(4625, 23, 15, 10, EXTERNAL_IP),
        event(4625, 23, 17, 10, EXTERNAL_IP),
        event(4625, 23, 19, 10, EXTERNAL_IP),
        event(4624, 23, 20, 10, EXTERNAL_IP),     # ... then RDP success
        event(4672, 23, 20, None, EXTERNAL_IP),   # special privileges
        event(4634, 23, 52, 10, EXTERNAL_IP),     # logoff
    ]
    marker.write_text(json.dumps(events, indent=2), encoding="utf-8")
    for filename, builder in json_sets.items():
        (base_dir / filename).write_text(
            json.dumps(builder(), indent=2), encoding="utf-8"
        )
    return base_dir


def _registry_events() -> list[dict]:
    """Registry corroboration for the storyline (JSON import shape)."""
    return [
        {
            "timestamp": _dt(9, 40).isoformat(),
            "category": "userassist",
            "program_path": r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
            "run_count": 142,
        },
        {
            # USB device appears two minutes after the RDP success,
            # before the archive shortcut is created at 23:35.
            "timestamp": _dt(23, 22).isoformat(),
            "category": "usb",
            "device_name": "SanDisk Ultra USB 3.0",
            "device_class": "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00",
            "serial": "4C530001230919115237",
        },
        {
            # Corroborates the Prefetch execution record at 23:31.
            "timestamp": _dt(23, 31).isoformat(),
            "category": "userassist",
            "program_path": rf"C:\Users\{USER}\Downloads\INVOICE_VIEWER.EXE",
            "run_count": 1,
        },
        {
            "timestamp": _dt(23, 37).isoformat(),
            "category": "recent_doc",
            "filename": "INVOICE_VIEWER.EXE",
            "mru_position": 0,
        },
        {
            # Persistence planted before logoff: autostart from AppData.
            "timestamp": _dt(23, 41).isoformat(),
            "category": "run_key",
            "key_path": r"Software\Microsoft\Windows\CurrentVersion\Run",
            "value_name": "InvoiceUpdate",
            "command": rf"C:\Users\{USER}\AppData\Roaming\InvoiceUpdate\updater.exe",
        },
    ]


def _jumplist_events() -> list[dict]:
    """Jump List entries for the storyline (JSON import shape)."""
    return [
        {
            "timestamp": _dt(13, 30).isoformat(),
            "target_path": rf"C:\Users\{USER}\Documents\Q4_Budget_Report.xlsx",
            "app_id": "1b4dd67f29cb1962",
            "app_name": "Windows Explorer",
            "pinned": False,
            "hostname": HOST,
            "entry_number": 1,
        },
        {
            # Same staged archive as the removable-media shortcut.
            "timestamp": _dt(23, 35).isoformat(),
            "target_path": r"E:\backup\client_data_2026.zip",
            "app_id": "1b4dd67f29cb1962",
            "app_name": "Windows Explorer",
            "pinned": False,
            "hostname": HOST,
            "entry_number": 2,
            "drive_type": "Removable",
            "volume_label": "USB BACKUP",
        },
    ]


def load_sample_data(store: ArtifactStore, base_dir: Path = SAMPLE_DIR) -> dict:
    """Generate (if needed) and ingest the sample set into its own case.

    Creates/reuses the dedicated sample case and seeds the storyline
    IOCs (idempotent: reloading never duplicates artifacts or IOCs).
    """
    generate_sample_data(base_dir)
    case = store.get_or_create_case(SAMPLE_CASE_NAME, SAMPLE_CASE_DESCRIPTION)
    result = ingest_path(store, base_dir, case_id=case["id"])
    for ioc in SAMPLE_IOCS:
        store.add_ioc(
            ioc["value"], ioc_type=ioc["type"],
            label=ioc["label"], case_id=case["id"],
        )
    return {**result, "case": store.get_case(case["id"])}


def _recyclebin_events() -> list[dict]:
    """Recycle Bin $I entries: daytime tidy-up + late-night cleanup."""
    return [
        {
            "timestamp": _dt(16, 5).isoformat(),
            "original_path": rf"C:\Users\{USER}\Documents\old_draft.docx",
            "file_size": 48_213,
            "format_version": 2,
        },
        {
            # The staged archive's local copy deleted before logoff.
            "timestamp": _dt(23, 48).isoformat(),
            "original_path": rf"C:\Users\{USER}\Documents\client_data_2026.zip",
            "file_size": 84_221_952,
            "format_version": 2,
        },
    ]


def _shimcache_events() -> list[dict]:
    """ShimCache entries corroborating the executions."""
    return [
        {
            "timestamp": _dt(9, 40).isoformat(),
            "executable_path": (
                r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
            ),
            "executed": True,
            "cache_position": 1,
        },
        {
            "timestamp": _dt(23, 31).isoformat(),
            "executable_path": rf"C:\Users\{USER}\Downloads\INVOICE_VIEWER.EXE",
            "executed": True,
            "cache_position": 0,
        },
    ]


def _amcache_events() -> list[dict]:
    """Amcache entries with SHA1s (fictional hashes for the sample)."""
    return [
        {
            "timestamp": _dt(9, 40).isoformat(),
            "full_path": (
                r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
            ),
            "sha1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
            "file_size": 28_311_552,
            "publisher": "Microsoft Corporation",
            "product_name": "Microsoft Outlook",
            "version": "16.0.17928.20114",
        },
        {
            "timestamp": _dt(23, 31).isoformat(),
            "full_path": rf"C:\Users\{USER}\Downloads\INVOICE_VIEWER.EXE",
            "sha1": "7c4a8d09ca3762af61e59520943dc26494f8941b",
            "file_size": 1_204_224,
            "publisher": "",
            "product_name": "",
            "version": "",
        },
    ]


def _shellbags_events() -> list[dict]:
    """ShellBags folder browsing: Documents by day, USB by night."""
    return [
        {
            "timestamp": _dt(13, 30).isoformat(),
            "folder_path": rf"C:\Users\{USER}\Documents",
        },
        {
            # USB backup folder browsed just before the archive copy.
            "timestamp": _dt(23, 33).isoformat(),
            "folder_path": r"E:\backup",
        },
    ]


def _mft_events() -> list[dict]:
    """$MFT creation records, including one timestomped binary."""
    return [
        {
            # Dropped into Temp two minutes before it was run.
            "timestamp": _dt(23, 29).isoformat(),
            "file_name": "INVOICE_VIEWER.EXE",
            "full_path": (
                rf"\Users\{USER}\AppData\Local\Temp\INVOICE_VIEWER.EXE"
            ),
            "record_number": 48213,
            "parent_reference": 39110,
            "file_size": 1_204_224,
            "in_use": True,
            "is_directory": False,
            "si_creation": _dt(23, 29).isoformat(),
            "fn_creation": _dt(23, 29).isoformat(),
        },
        {
            # Archive created in Documents, then copied to USB.
            "timestamp": _dt(23, 34).isoformat(),
            "file_name": "client_data_2026.zip",
            "full_path": rf"\Users\{USER}\Documents\client_data_2026.zip",
            "record_number": 48220,
            "parent_reference": 12044,
            "file_size": 84_221_952,
            "in_use": True,
            "is_directory": False,
            "si_creation": _dt(23, 34).isoformat(),
            "fn_creation": _dt(23, 34).isoformat(),
        },
        {
            # Persistence binary with a backdated $SI creation time:
            # $FN shows it was really created at 23:41.
            "timestamp": _dt(23, 41).isoformat(),
            "file_name": "updater.exe",
            "full_path": (
                rf"\Users\{USER}\AppData\Roaming\InvoiceUpdate\updater.exe"
            ),
            "record_number": 48231,
            "parent_reference": 48230,
            "file_size": 412_672,
            "in_use": True,
            "is_directory": False,
            "si_creation": datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc).isoformat(),
            "fn_creation": _dt(23, 41).isoformat(),
        },
    ]


def _win_timeline_events() -> list[dict]:
    """Windows Timeline file-open activities."""
    return [
        {
            "timestamp": _dt(13, 30).isoformat(),
            "app_name": "EXCEL.EXE",
            "activity_type": 16,
            "display_text": "Q4_Budget_Report.xlsx",
            "content_uri": (
                f"file:///C:/Users/{USER}/Documents/Q4_Budget_Report.xlsx"
            ),
        },
        {
            "timestamp": _dt(23, 34).isoformat(),
            "app_name": "Windows Explorer",
            "activity_type": 16,
            "display_text": "client_data_2026.zip",
            "content_uri": (
                f"file:///C:/Users/{USER}/Downloads/client_data_2026.zip"
            ),
        },
    ]
