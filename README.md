# Endpoint Artifact Intelligence Dashboard

A digital forensics (DFIR) tool that collects Windows endpoint artifacts,
normalises them into one model, flags suspicious activity with explainable
rules, and presents everything in an investigator dashboard backed by a
REST API.

Built by **Rizwan Ahmed** (BS Software Engineering, Mirpur University of
Science and Technology) as part of a DFIR portfolio. Phase 1 is the
Python core engine, Phase 2 the Next.js dashboard in `frontend/`, and
Phase 3 adds Jump List + Registry parsers, MAM/Xpress Prefetch
decompression, and CSV/JSON/PDF report export. Phase 4 adds Recycle
Bin, ShimCache, Amcache, ShellBags, $MFT and Windows Timeline
parsers — twelve artifact sources in one timeline.

## Screenshots

![Overview — totals, per-source counts and flagged activity](docs/screenshots/overview.png)

![Timeline — chronological, colour-coded by source](docs/screenshots/timeline.png)

![Artifact Explorer — search, filters and CSV/JSON export](docs/screenshots/explorer.png)

## What it does

| Artifact source | What is extracted |
|---|---|
| **Prefetch** (`.pf`) | Executable name + full path, run count, last run times (format versions 17/23/26/30/31), referenced files. MAM-compressed files (Windows 10/11) are decompressed with a pure-Python Xpress Huffman codec. |
| **Shortcuts** (`.lnk`) | Target path, target creation/access/write times, target size, drive type, volume label + serial, working directory, arguments. |
| **Event Logs** (`.evtx` / JSON) | Logon events 4624 (success), 4625 (failed), 4634 (logoff), 4672 (special logon) with user, source IP, logon type and workstation. Real `.evtx` files are read with `python-evtx`; a JSON import format carries the same fields. |
| **Browser history** (Chrome/Edge `History`) | URL, page title, visit count, last visit time. The locked database is copied before reading, so live profiles are safe. |
| **Jump Lists** (`*.automaticDestinations-ms`, `*.customDestinations-ms`) | Per-application recent items: embedded LNK streams parsed for target path/drive/volume, enriched with DestList metadata (hostname, entry number, last modification, pin status). DestList entries whose LNK stream is gone are still reported. |
| **Registry hives** (`NTUSER.DAT`, `SYSTEM`, `SOFTWARE`) | UserAssist (ROT13-decoded program paths, run count, last execution), USBSTOR mass-storage history (device name + serial), Run/RunOnce autostart entries, RecentDocs (MRU order). |
| **Recycle Bin** (`$I` files) | Original path, original size, deletion time, format version (1 = Vista–8.1, 2 = Windows 10+), paired `$R` content filename. |
| **ShimCache / AppCompatCache** (from `SYSTEM` hive or raw blob) | Executable path (NT device paths normalised), last-modified time, execution flag, cache position. Windows 8/8.1/10 `00ts`/`10ts` entry formats. |
| **Amcache** (`Amcache.hve`) | Binary full path, SHA1, size, publisher, product, version, link date (Windows 10+ `InventoryApplicationFile`; legacy Windows 8/8.1 `Root\File` entries with raw values preserved). |
| **ShellBags** (`NTUSER.DAT` / `USRCLASS.DAT` BagMRU) | Folders browsed in Explorer, reconstructed from shell items (root GUIDs, drives, file entries), with key last-write times. Unknown shell-item types degrade to partial paths. |
| **$MFT** (NTFS Master File Table) | Per-file $STANDARD_INFORMATION + $FILE_NAME timestamps, parent-reference path reconstruction, size, in-use/deleted state. USA fixup validated per record (failures skipped + counted). Capped at 5,000 emitted records. |
| **Windows Timeline** (`ActivitiesCache.db`) | App/file activity: app name, activity type, display text, `contentUri` file path, start/end times. Read-only open; WAL sidecars are copied first so evidence is never modified. |

One hive file can feed several parsers at once: a `SYSTEM` hive yields
registry + ShimCache records, `NTUSER.DAT` yields registry + ShellBags,
and `Amcache.hve` yields Amcache records.

Every artifact becomes one normalised record — `source_type`, primary
`timestamp` (UTC), human-readable `title`, structured `details`,
`flagged` + explainable `flag_reasons` — stored in SQLite with
duplicate-safe ingest (re-ingesting the same file never duplicates rows).

### Flag rules (explainable, no black box)

- Executable/shortcut target under **Temp, AppData or Downloads**
  (common malware staging locations)
- Shortcut target on **removable media** (possible USB activity)
- **Failed-logon burst**: 3+ failed logons for the same user within
  10 minutes (possible password guessing)
- Browser visits to known **file-sharing / paste sites**
  (possible data exfiltration)
- **Run-key autostart** entries pointing into Temp/AppData/Downloads
  (possible persistence)
- **USB mass-storage** device connections (correlate with file access)
- Executables/scripts in **RecentDocs**, and Jump List targets in
  suspicious locations or on removable media
- **Deleted executables/scripts** in the Recycle Bin, and **archives
  deleted from Documents/Desktop** (possible staging cleanup)
- **ShimCache execution flag** set for a binary in Temp/AppData/Downloads
- **Amcache binaries with no recorded publisher** (unsigned/unknown
  origin), and Amcache/ShimCache entries in suspicious locations
- **ShellBags folders browsed on non-system drives** (possible
  removable-media activity) or in Temp/AppData
- **$MFT timestomping**: $SI creation well before $FN creation, or $SI
  creation with zero sub-second precision while $FN has precision;
  deleted executables still present in the $MFT
- **Windows Timeline file-opens** of archives/executables from
  Temp/AppData/Downloads

## Architecture

```
 evidence files                backend (Python / FastAPI)              clients
 ──────────────                ──────────────────────────              ───────
  *.pf  ──┐                    ┌──────────────────────┐
  *.lnk ──┤   parsers          │  unified model       │   REST API   ┌────────────┐
  *.evtx ─┼─► (pure Python) ─► │  + flag rule engine  │ ───────────► │  Next.js   │
  History ┤                    │  + SQLite store      │   /api/...   │  dashboard │
  JumpList┤                    │  + CSV/JSON/PDF      │              │            │
  hives  ─┤                    │    report export     │              └────────────┘
  $I/$MFT ┤
  Timeline┘
  *.json ─┘                    └──────────────────────┘
        CLI: python -m app.cli ingest / sample / stats
```

## Quick start

Requires Python 3.11+. Everything runs on Linux, macOS or Windows —
the bundled sample dataset demos the full pipeline without needing a
real Windows evidence image.

```bash
cd backend
pip install -r requirements.txt

# 1. Generate + load the sample investigation scenario
python -m app.cli sample

# 2. Start the API
uvicorn app.main:app --reload --port 8000
```

Then explore:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/api/stats
curl "http://localhost:8000/api/artifacts?flagged=true"
curl "http://localhost:8000/api/timeline?type=evtx"
```

Interactive API docs are at <http://localhost:8000/docs>.

### Dashboard (frontend)

Requires Node.js 20+. With the backend running on port 8000:

```bash
cd frontend
npm install
npm run dev        # development, http://localhost:3000
# or production:
npm run build && npm start
```

Open <http://localhost:3000>. The header shows live backend status;
**Load sample data** fills the store with the sample scenario,
**Upload evidence** ingests `.pf` / `.lnk` / `.evtx` / `History` /
Jump List / registry hive / `$I` / `$MFT` / `ActivitiesCache.db` /
JSON files (click or drag-and-drop), and
**PDF report** downloads a formatted investigation report (executive
summary, flagged findings with reasons, chronological timeline,
inventory by source). Views: **Overview** (totals, flagged count,
per-source bars, flagged highlights), **Timeline** (chronological,
grouped by date/hour, colour-coded by source, expandable detail), and
**Artifact Explorer** (search, source filter, flagged-only toggle,
pagination, full-record modal, and **CSV/JSON export** buttons that
respect the current filters). If the backend is stopped, the page
shows a "Backend offline" state and reconnects automatically; an empty
store shows a guided empty state.

The API base URL defaults to `http://localhost:8000` and can be changed
with `NEXT_PUBLIC_API_URL` (see `frontend/.env.example`).

### Sample scenario

The sample set tells one story across all twelve artifact types: user
`a.khan` on `WS-FINANCE-07` works a normal Friday and logs off — then
late at night a failed-logon burst from an external IP is followed by a
successful RDP logon, a USB mass-storage device connection, visits to
file-sharing/paste sites, a suspicious executable dropped in Temp
($MFT) and run from Downloads (corroborated by Prefetch, UserAssist,
RecentDocs, ShimCache and Amcache with its SHA1), the USB backup folder
browsed in Explorer (ShellBags), a staged archive created, opened
(Windows Timeline) and copied to the USB drive (shortcut + Jump List),
a Run-key persistence entry planted in AppData whose binary carries a
backdated $MFT creation time (timestomping), and the archive's local
copy deleted to the Recycle Bin before logoff.
Loading it produces **40 artifacts, 20 of them flagged**.

### Ingesting real evidence

```bash
# Single file (type auto-detected) or a whole directory tree
python -m app.cli ingest /path/to/evidence/
python -m app.cli ingest /path/to/Security.evtx

# Or upload through the API
curl -X POST http://localhost:8000/api/ingest -F "file=@INVOICE_VIEWER.EXE-9C8D7E6F.pf"
```

The database defaults to `backend/data/artifacts.db`
(override with the `EAID_DB_PATH` environment variable).

## API reference

| Endpoint | Description |
|---|---|
| `GET /health` | Service health check |
| `GET /api/stats` | Totals, counts by type, flagged count, earliest/latest timestamps |
| `GET /api/artifacts` | List with filters: `type`, `search`, `flagged`, `limit`, `offset` |
| `GET /api/artifacts/{id}` | Single artifact |
| `GET /api/timeline` | Chronological list; optional `type`, `start`, `end` (ISO-8601) |
| `GET /api/export?format=csv\|json` | Download artifacts (same `type`/`search`/`flagged` filters as `/api/artifacts`, chronological) |
| `GET /api/report` | PDF investigation report: summary, flagged findings, timeline, inventory |
| `POST /api/ingest` | Multipart file upload, auto-detected and parsed |
| `POST /api/sample-data` | Generate + load the sample scenario |

### JSON import formats

For evidence exported by other tools (and for the sample scenario),
nine JSON shapes are auto-detected by entry keys:

- **Event Log** — entries with `event_id`, `timestamp`, `target_user`,
  `ip_address`, `logon_type`, `workstation`.
- **Registry** — entries with `timestamp` and `category`
  (`userassist` | `usb` | `run_key` | `recent_doc`) plus category
  fields (`program_path`/`run_count`, `device_name`/`serial`,
  `value_name`/`command`/`key_path`, `filename`).
- **Jump List** — entries with `timestamp`, `target_path`, and optional
  `app_id`, `app_name`, `pinned`, `hostname`, `entry_number`,
  `drive_type`, `volume_label`.
- **Recycle Bin** — entries with `timestamp` (deletion time),
  `original_path`, optional `file_size`, `format_version`.
- **ShimCache** — entries with `timestamp` (last-modified),
  `executable_path`, optional `executed`, `cache_position`.
- **Amcache** — entries with `timestamp`, `full_path`, `sha1`, optional
  `file_size`, `publisher`, `product_name`, `version`, `link_date`.
- **ShellBags** — entries with `timestamp`, `folder_path`, optional
  `partial_path`.
- **$MFT** — entries with `timestamp` ($FN creation), `file_name`,
  `record_number`, optional `full_path`, `parent_reference`,
  `file_size`, `in_use`, `is_directory`, `si_creation`, `fn_creation`.
- **Windows Timeline** — entries with `timestamp`, `activity_type`,
  optional `app_name`, `display_text`, `content_uri`, `end_time`.

Flag rules apply to JSON imports exactly as they do to binary parsers.

## Project structure

```
endpoint-artifact-intelligence-dashboard/
├── README.md
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py          # FastAPI application + routes
│   │   ├── cli.py           # python -m app.cli ingest|sample|stats
│   │   ├── models.py        # unified ArtifactRecord model
│   │   ├── db.py            # SQLite store (dedupe, stats, timeline)
│   │   ├── ingest.py        # file/directory ingest service
│   │   ├── flags.py         # cross-record flag rules (logon bursts)
│   │   ├── export.py        # CSV / JSON export
│   │   ├── report.py        # PDF investigation report (reportlab)
│   │   ├── common.py        # FILETIME / Chrome-time conversion, path checks
│   │   ├── sample.py        # sample scenario generator (+ file writers)
│   │   └── parsers/
│   │       ├── prefetch.py  # .pf parser (v17–v31, MAM decompression)
│   │       ├── xpress.py    # Xpress Huffman codec (pure Python)
│   │       ├── lnk.py       # .lnk parser ([MS-SHLLINK])
│   │       ├── evtx.py      # .evtx (python-evtx) + JSON logon import
│   │       ├── browser.py   # Chrome/Edge History parser
│   │       ├── jumplist.py  # Jump Lists (olefile + DestList) + JSON import
│   │       ├── registry.py  # registry hives (python-registry) + JSON import
│   │       ├── recyclebin.py # Recycle Bin $I metadata + JSON import
│   │       ├── shimcache.py # AppCompatCache blob/hive + JSON import
│   │       ├── amcache.py   # Amcache.hve + JSON import
│   │       ├── shellbags.py # BagMRU shell items + JSON import
│   │       ├── mft.py       # NTFS $MFT records + JSON import
│   │       └── win_timeline.py # ActivitiesCache.db + JSON import
│   ├── sample_data/         # generated sample evidence
│   └── tests/               # pytest suite (parsers, flags, DB, API)
└── frontend/                # Phase 2 — Next.js dashboard
    ├── app/
    │   ├── layout.tsx       # root layout + metadata
    │   ├── page.tsx         # dashboard shell: tabs, states, actions
    │   └── globals.css      # Tailwind v4 theme (dark DFIR palette)
    ├── components/
    │   ├── Header.tsx       # title, backend status, sample/upload
    │   ├── Overview.tsx     # stat cards, per-source bars, flagged list
    │   ├── Timeline.tsx     # grouped chronological timeline
    │   ├── Explorer.tsx     # search/filter/pagination table
    │   ├── ArtifactDetail.tsx  # full-record modal
    │   └── ui.tsx           # badges, flag markers, detail renderer
    └── lib/
        ├── api.ts           # typed API client (NEXT_PUBLIC_API_URL)
        └── format.ts        # timestamps, labels, per-type colours
```

## Tests

```bash
cd backend
python -m pytest tests/ -q
```

72 tests cover each parser against generated fixtures with known ground
truth (including a hand-built OLE compound file for Jump Lists,
synthetic registry hives, MAM/Xpress round-trips, byte-built $I /
ShimCache / $MFT fixtures with USA fixup, shell-item BagMRU trees, and
an ActivitiesCache.db with a live WAL), the flag rules, ingest
de-duplication, CSV/JSON/PDF export, and every API endpoint.

## Roadmap

- **Phase 1 — Core engine (done):** four parsers, unified model, flag
  rules, SQLite store, CLI, REST API, sample scenario, test suite.
- **Phase 2 — Dashboard (done):** Next.js front end — overview stats,
  unified timeline visualisation, artifact explorer with search/filters,
  flagged activity view, sample-data loader and evidence upload.
- **Phase 3 — Depth (done):** Jump List and Registry parsers
  (UserAssist, USBSTOR, Run keys, RecentDocs), MAM/Xpress Huffman
  decompression for Windows 10/11 Prefetch, CSV/JSON export and PDF
  investigation report, dashboard colours/filters for the new types,
  README screenshots.
- **Phase 4 — More parsers (done):** Recycle Bin $I, ShimCache
  (AppCompatCache from SYSTEM hive or raw blob), Amcache, ShellBags,
  $MFT (with timestomping detection), and Windows Timeline
  (ActivitiesCache.db) parsers; combined hive dispatch; dashboard
  colours/filters for all twelve source types; extended sample
  scenario (40 artifacts, 20 flagged).
- **Phase 5 — Ideas:** USN journal, Firefox history, Sigma-style rule
  packs, IOC matching, multi-host case management, live demo hosting.

## Limitations

- Event Log support focuses on logon events (4624/4625/4634/4672).
- Browser support covers Chromium-based browsers (Chrome/Edge);
  Firefox (`places.sqlite`) is planned.
- Jump List AppID-to-application mapping covers only verified entries
  (currently Windows Explorer); unknown AppIDs are reported as hashes.
- Registry timestamps for USB/Run/RecentDocs come from key last-write
  times, which record the most recent change to the key, not
  necessarily the first connection/creation.
- ShimCache support covers the Windows 8/8.1/10 `00ts`/`10ts` entry
  formats; Windows 7 and earlier AppCompatCache layouts are not parsed.
  The execution flag is read from the entry data section (bit `0x2`),
  per public format research.
- Amcache legacy (Windows 8/8.1) entries extract the documented
  full-path value; other numeric values are preserved raw in the
  record details instead of being mapped speculatively.
- ShellBags decodes root-GUID, drive and file-entry shell items;
  other item types (network, known-folder, property-store items)
  produce partial paths, flagged as such in the record details.
  Long names inside file-entry extension blocks are recovered with a
  documented heuristic scan.
- $MFT parsing assumes 1024-byte records (4096 auto-detected), caps
  output at 5,000 records, and reconstructs volume-relative paths
  (the drive letter is not stored in the $MFT). The primary timestamp
  is $FILE_NAME creation, which timestomping tools cannot rewrite.
- Windows Timeline activity-type names cover the commonly documented
  values; unknown types are reported numerically.
- Phase 3/4 binary parsers are verified against spec-built fixtures
  (hand-built blobs, synthetic hives read back through
  python-registry), not yet against evidence files from a real
  Windows installation.
