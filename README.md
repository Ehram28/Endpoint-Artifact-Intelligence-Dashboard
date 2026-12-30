<div align="center">

# 🛡️ Endpoint Artifact Intelligence Dashboard

**Twelve Windows forensic artifacts. One timeline. Every flag explained.**

A DFIR investigation tool that parses Windows endpoint artifacts, normalises
them into a single model, flags suspicious activity with explainable rules
mapped to MITRE ATT&CK, and presents the evidence in an investigator
dashboard with cases, IOC matching, analyst notes and PDF reporting.

[![Live Demo](https://img.shields.io/badge/Live_Demo-Open_Dashboard-10b981?style=for-the-badge)](https://endpoint-artifact-intelligence-dash.vercel.app)
[![Status](https://img.shields.io/badge/Status-In_Progress-f59e0b?style=for-the-badge)](#roadmap)
[![Tests](https://img.shields.io/badge/Tests-109_passing-10b981?style=for-the-badge)](#tests)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](#quick-start)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](#architecture)
[![Next.js](https://img.shields.io/badge/Next.js_16-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](#architecture)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](#architecture)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-c0392b?style=for-the-badge)](#detection-explainable-flags--mitre-attck)

[![Try the live demo](https://img.shields.io/badge/%E2%96%B6_Try_the_Live_Demo-10b981?style=for-the-badge)](https://endpoint-artifact-intelligence-dash.vercel.app)

*Read-only sample investigation, loaded automatically — no login needed.
The free demo backend may take ~1 minute to wake up on first visit.*

> 🚧 **Status: In progress** — actively developed. Core phases and the live
> demo are complete; validating the parsers against real Windows evidence is
> the next milestone (see [Roadmap](#roadmap) and [Limitations](#limitations)).

[![Sample investigation](https://img.shields.io/badge/Sample_Investigation-059669?style=flat-square)](#the-sample-investigation)
[![Screenshots](https://img.shields.io/badge/Screenshots-059669?style=flat-square)](#screenshots)
[![Parsers](https://img.shields.io/badge/Parsers-059669?style=flat-square)](#artifact-parsers)
[![Detection](https://img.shields.io/badge/Detection-059669?style=flat-square)](#detection-explainable-flags--mitre-attck)
[![Quick start](https://img.shields.io/badge/Quick_Start-059669?style=flat-square)](#quick-start)
[![API](https://img.shields.io/badge/API-059669?style=flat-square)](#api-reference)
[![Roadmap](https://img.shields.io/badge/Roadmap-059669?style=flat-square)](#roadmap)
[![Documentation](https://img.shields.io/badge/Documentation-PDF-059669?style=flat-square)](docs/documentation/Endpoint_Artifact_Intelligence_Dashboard_Documentation.pdf)

</div>

![Overview — case totals, per-source counts, flagged activity and ATT&CK techniques](docs/screenshots/overview.png)

---

## Why this project

A real endpoint investigation means correlating a dozen artifact types that
were never designed to agree with each other: Prefetch says a program ran,
UserAssist corroborates it, the $MFT says when the file appeared, the Event
Log says who logged on, and a Run key says what survives reboot. This
dashboard does that correlation in one place:

| | |
|---|---|
| 🔍 **12 artifact parsers** | Prefetch (incl. MAM decompression), LNK, Jump Lists, Event Logs, browser history, Registry, ShimCache, Amcache, ShellBags, $MFT, Recycle Bin and Windows Timeline — all normalised into one record model |
| 🚩 **Explainable flags** | Rule-based detection with a human-readable reason on every flag — no black box. Each rule is mapped to a MITRE ATT&CK technique |
| 🎯 **IOC matching** | Import hashes, IPs, domains and filenames; matches are applied at ingest and retroactively across the case |
| 🗂️ **Case management** | Artifacts, IOCs, notes and bookmarks scoped per investigation, with per-case de-duplication |
| 📝 **Analyst workflow** | Bookmark key evidence, attach notes, filter and search across every source at once |
| 📄 **Reporting** | CSV/JSON export plus a formatted PDF investigation report (summary, flagged findings, ATT&CK, IOCs, notes, timeline) |
| 🔐 **Authentication** | Admin / analyst / viewer roles, hashed passwords and sessions, read-only public demo mode |
| 🧪 **109 backend tests** | Every parser verified against generated fixtures with known ground truth |

Built by **Rizwan Ahmed**, BS Software Engineering student at Mirpur
University of Science and Technology (MUST), as a DFIR portfolio project —
designed, built and deployed end to end: parsers, API, dashboard,
authentication, tests and the live demo above.

---

## The sample investigation

The bundled sample case is a complete fictional intrusion, told across all
twelve artifact types. User `a.khan` on host `WS-FINANCE-07` works a normal
Friday — then, hours after logging off, someone logs back in.

| Time (UTC, Fri 18 Dec 2026) | What happened | Evidence |
|---|---|---|
| 08:57 | a.khan logs on locally | Event Log 4624 |
| 09:40 | Outlook runs | UserAssist · ShimCache · Amcache |
| 13:30 | `Q4_Budget_Report.xlsx` opened | Jump List · ShellBags · Windows Timeline · LNK |
| 17:58 | a.khan logs off | Event Log 4634 |
| **23:14–23:19** | **Four failed RDP logons** from `185.220.101.47` | Event Log 4625 ×4 → brute-force flag |
| **23:20** | **Successful RDP logon** with special privileges | Event Log 4624 + 4672 |
| 23:22 | SanDisk USB mass-storage device connected | Registry USBSTOR |
| 23:24–23:26 | Visits to mega[.]nz and pastebin[.]com | Browser history |
| 23:29 | `INVOICE_VIEWER.EXE` appears in Temp | $MFT |
| 23:31 | It executes from Downloads — unsigned, hash recorded | Prefetch · UserAssist · ShimCache · Amcache |
| 23:33 | `E:\backup` folder browsed on the USB drive | ShellBags |
| 23:34 | `client_data_2026.zip` created and opened | $MFT · Windows Timeline |
| 23:35 | The archive is now on the USB drive | Jump List · LNK |
| 23:41 | Run-key persistence planted in AppData; its binary's creation time is backdated to January | Registry Run key · $MFT timestomping |
| 23:48 | Local copy of the archive deleted | Recycle Bin $I |
| 23:52 | Logoff | Event Log 4634 |

Loading the sample produces **40 artifacts, 23 flagged** — 20 by the flag
rules, plus 3 more (the successful RDP logon, special-privilege logon and
logoff) matched by the seeded attacker-IP IOC. A file-sharing-domain IOC
and the dropper's Amcache SHA1 IOC are seeded too: **9 IOC-matched
artifacts** in total. Explore it in the
[live demo](https://endpoint-artifact-intelligence-dash.vercel.app), or load
it locally with `python -m app.cli sample`.

---

## Screenshots

**Timeline** — every artifact in chronological order, colour-coded by
source, flagged items carrying their reasons and ATT&CK chips.

![Timeline — chronological, colour-coded by source](docs/screenshots/timeline.png)

**Artifact Explorer** — search, source filters, flagged/bookmarked toggles,
full-record detail with analyst notes, CSV/JSON export.

![Artifact Explorer — search, filters, bookmarks and CSV/JSON export](docs/screenshots/explorer.png)

**IOCs** — case indicators with live match counts; add one at a time or
bulk-import a list.

![IOCs — case indicators with match counts, add/import panel](docs/screenshots/iocs.png)

**Login** — investigator authentication; the public demo stays read-only
for anonymous visitors.

![Login — investigator authentication](docs/screenshots/login.png)

---

## Architecture

```mermaid
flowchart LR
    subgraph Evidence["Evidence files"]
        E1["Prefetch .pf · LNK · Jump Lists"]
        E2["Event Logs .evtx · Browser History"]
        E3["Registry hives · ShimCache · Amcache"]
        E4["ShellBags · $MFT · Recycle Bin $I"]
        E5["Windows Timeline · JSON imports"]
    end

    subgraph Backend["Backend — Python / FastAPI"]
        P["12 parsers<br/>(pure Python)"]
        N["Normalisation<br/>one record model"]
        F["Flag rule engine<br/>+ MITRE ATT&CK mapping"]
        I["IOC matching<br/>ingest-time + retroactive"]
        DB[("SQLite<br/>cases · artifacts · IOCs<br/>users · sessions")]
        API["REST API<br/>/api/..."]
        X["Export<br/>CSV · JSON · PDF report"]
    end

    subgraph Clients["Clients"]
        UI["Next.js 16 dashboard<br/>TypeScript · Tailwind"]
        CLI["CLI<br/>ingest · sample · stats"]
    end

    Evidence --> P --> N --> F --> DB
    I --> DB
    DB --> API --> UI
    DB --> X
    CLI --> P
    UI -->|"upload evidence"| P
```

Every artifact becomes one normalised record — `source_type`, primary
`timestamp` (UTC), human-readable `title`, structured `details`, `flagged`
plus explainable `flag_reasons` — stored in SQLite with duplicate-safe
ingest: re-ingesting the same file into the same case never duplicates rows.
One hive file can feed several parsers at once: a `SYSTEM` hive yields
registry + ShimCache records, `NTUSER.DAT` yields registry + ShellBags, and
`Amcache.hve` yields Amcache records.

---

## Artifact parsers

| Artifact | Source | What it proves | Example flags |
|---|---|---|---|
| **Prefetch** | `.pf` files, format v17–v31; Windows 10/11 MAM-compressed files decompressed with a pure-Python Xpress Huffman codec | A program executed: name, full path, run count, last run times, referenced files | Executable in Temp / AppData / Downloads |
| **Shortcuts (LNK)** | `.lnk` files | A file was opened: target path, target timestamps and size, drive type, volume label + serial, arguments | Target in a staging folder or on removable media |
| **Jump Lists** | `*.automaticDestinations-ms`, `*.customDestinations-ms` (embedded LNK streams + DestList metadata) | Per-application recent items, with hostname, entry number, pin status; entries whose LNK stream is gone are still reported | Suspicious or removable-media targets |
| **Event Logs** | `.evtx` (via `python-evtx`) or JSON import | Logons: 4624 success, 4625 failed, 4634 logoff, 4672 special logon — user, source IP, logon type, workstation | Failed-logon burst (3+ in 10 minutes) |
| **Browser history** | Chrome/Edge `History` (copied before reading, so live profiles are safe) | URL, page title, visit count, last visit time | File-sharing / paste site visits |
| **Registry** | `NTUSER.DAT`, `SYSTEM`, `SOFTWARE` hives | UserAssist program runs (ROT13-decoded), USBSTOR device history, Run/RunOnce autostarts, RecentDocs | Run key into a user-writable path; USB mass-storage connection |
| **ShimCache** | AppCompatCache in the `SYSTEM` hive or a raw blob (Win 8/8.1/10 `00ts`/`10ts`) | Executable presence: path, last-modified time, execution flag, cache position | Execution flag set for a binary in Temp / AppData / Downloads |
| **Amcache** | `Amcache.hve` (Win 10+ inventory; legacy Win 8/8.1 entries preserved raw) | Binary full path, **SHA1**, size, publisher, product, version, link date | No recorded publisher (unsigned/unknown); suspicious location |
| **ShellBags** | BagMRU in `NTUSER.DAT` / `USRCLASS.DAT` | Folders browsed in Explorer, reconstructed from shell items with key last-write times | Folders browsed on non-system drives or in Temp/AppData |
| **$MFT** | NTFS Master File Table (USA fixup validated per record; 5,000-record cap) | Per-file $STANDARD_INFORMATION + $FILE_NAME timestamps, reconstructed paths, size, deleted state | **Timestomping** ($SI vs $FN mismatch); deleted executables |
| **Recycle Bin** | `$I` metadata files (v1 Vista–8.1, v2 Windows 10+) | Original path, original size, deletion time, paired `$R` filename | Deleted executables; archives deleted from Documents/Desktop |
| **Windows Timeline** | `ActivitiesCache.db` (read-only; WAL sidecars copied first) | App/file activity: app name, activity type, display text, file path, start/end times | Archives/executables opened from Temp / AppData / Downloads |

---

## Detection: explainable flags + MITRE ATT&CK

Every flag carries a human-readable reason, and every rule is mapped to the
MITRE ATT&CK technique it represents. Reasons appear as chips in the
dashboard, per artifact in exports, and summarised on the Overview and in
the PDF report.

| Flag rule | ATT&CK technique | Tactic |
|---|---|---|
| Failed-logon burst (3+ failed logons, same user, 10 minutes) | T1110.001 Brute Force: Password Guessing | Credential Access |
| Run-key autostart into Temp/AppData/Downloads | T1547.001 Registry Run Keys / Startup Folder | Persistence |
| $MFT timestomping ($SI creation well before $FN, or zero sub-second precision in $SI only) | T1070.006 Indicator Removal: Timestomp | Defense Evasion |
| Deleted executable/archive (Recycle Bin, $MFT) | T1070.004 Indicator Removal: File Deletion | Defense Evasion |
| USB mass-storage / removable-media activity | T1052.001 Exfiltration Over USB | Exfiltration |
| File-sharing / paste site visits | T1567.002 Exfiltration to Cloud Storage | Exfiltration |
| Execution or presence in Temp/AppData/Downloads | T1204.002 User Execution: Malicious File | Execution |
| Amcache binary with no recorded publisher | T1036 Masquerading | Defense Evasion |

### IOC matching

Per-case indicators — `sha1`, `md5`, `ip`, `domain`, `filename` — with
labels. Add one at a time (type auto-detected) or bulk-import CSV
(`type,value,label`), JSON, or one-per-line text. Matching runs **at
ingest** and **retroactively** when an IOC is added, against Amcache SHA1s,
browser domains/URL hosts (subdomains match a parent-domain IOC), event-log
source IPs, and file names/paths. A match adds a distinct `IOC match: ...`
flag reason — deliberately **without** an ATT&CK tag, because an indicator
match is correlation, not observed behaviour. Removing an IOC un-flags
artifacts it alone had flagged.

---

## Investigator workflow

- **Cases** — artifacts, IOCs, notes and bookmarks are scoped to a case.
  Switch, create and delete cases from the dashboard header; every API
  query takes a `case_id` (omitted = the Default case). The same evidence
  can be ingested into two cases independently (de-duplication is
  per-case). Older databases migrate in place on first open.
- **Analyst notes + bookmarks** — star any artifact (Explorer / Timeline /
  detail modal) and attach a free-text note in the detail modal.
  Bookmarked-only filter in the Explorer; notes are searchable and included
  in CSV/JSON export and the PDF report.
- **Views** — **Overview** (totals, flagged/IOC/bookmarked counts,
  per-source bars, flagged highlights, ATT&CK techniques observed),
  **Timeline** (chronological, grouped by date/hour, colour-coded by
  source, expandable detail), **Artifact Explorer** (search, source
  filter, flagged/bookmarked toggles, pagination, full-record modal,
  filter-aware CSV/JSON export) and **IOCs** (indicators with match
  counts, add/import/delete). The header shows live backend status, the
  case switcher, sample-data loader, evidence upload (click or
  drag-and-drop) and one-click PDF report. A stopped backend shows a
  "Backend offline" state and reconnects automatically; an empty case
  shows a guided empty state.

---

## Authentication and roles

Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 iterations, per-user
salt, minimum length 12). Login returns a bearer token; only its SHA-256
hash is stored server-side, sessions expire after 12 hours, logout revokes
the session, changing a password revokes the user's other sessions, and
repeated failed logins are throttled per client IP.

| Role | Access |
|---|---|
| **Admin** | Everything, including user management |
| **Analyst** | Cases, evidence ingest/upload, notes/bookmarks, IOCs, exports |
| **Viewer** | Read-only dashboard access plus CSV/JSON/PDF export |

Access depends on configuration:

- **Users exist** — authentication is required and roles are enforced on
  every API endpoint.
- **`DEMO_MODE=true`** — anonymous visitors receive viewer access so the
  public sample investigation stays explorable; mutation attempts return
  `403`. Logging in unlocks the account's role.
- **Local open mode** — with no users and demo mode off, the original
  local workflow remains open and `/health` reports `auth_enabled:false`
  with a startup warning. Do not expose this mode publicly.

Bootstrap the first admin by setting `ADMIN_USERNAME` and `ADMIN_PASSWORD`
before starting the backend against a database with no users (the variables
are ignored once users exist). Admins can then create, deactivate and
delete users, change roles and reset passwords from the dashboard **Users**
tab; users change their own password from the header. The last active
admin cannot be deleted, demoted or deactivated, and admins cannot
delete/deactivate/demote themselves.

---

## Quick start

Requires **Python 3.11+** and **Node.js 20+**. Everything runs on Linux,
macOS or Windows — the bundled sample dataset demos the full pipeline
without needing a real Windows evidence image.

### Backend

```bash
cd backend
pip install -r requirements.txt

# 1. Generate + load the sample investigation scenario
python -m app.cli sample

# 2. Start the API
uvicorn app.main:app --reload --port 8000
```

On Windows PowerShell, activate a virtual environment first if you use one
(`.venv\Scripts\activate`); the commands are otherwise identical. Then
explore:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/api/cases
curl "http://localhost:8000/api/stats?case_id=2"
curl "http://localhost:8000/api/artifacts?flagged=true&case_id=2"
curl "http://localhost:8000/api/timeline?type=evtx&case_id=2"
```

Interactive API docs are at <http://localhost:8000/docs>. The database
defaults to `backend/data/artifacts.db` (override with `EAID_DB_PATH`).

### Frontend

With the backend running on port 8000:

```bash
cd frontend
npm install
npm run dev        # development — http://localhost:3000
# or production:
npm run build && npm start
```

Open <http://localhost:3000> and click **Load sample data** — or ingest
your own evidence. The API base URL defaults to `http://localhost:8000` and
can be changed with `NEXT_PUBLIC_API_URL` (see `frontend/.env.example`).

### Ingesting real evidence

```bash
# Single file (type auto-detected) or a whole directory tree
python -m app.cli ingest /path/to/evidence/
python -m app.cli ingest /path/to/Security.evtx --case "WS-FINANCE-07"
python -m app.cli cases
python -m app.cli stats --case "WS-FINANCE-07"

# Or upload through the API (case_id form field optional)
curl -X POST http://localhost:8000/api/ingest \
  -F "file=@INVOICE_VIEWER.EXE-9C8D7E6F.pf" -F "case_id=2"
```

Uploads accept `.pf`, `.lnk`, `.evtx`, `History`, Jump List, registry hive,
`$I`, `$MFT`, `ActivitiesCache.db` and JSON files, by click or
drag-and-drop in the dashboard, or via the CLI/API above.

---

## API reference

All artifact endpoints accept `case_id` (omitted = Default case). When
users exist, send `Authorization: Bearer <token>` from login; viewer is the
minimum role for reads/exports, analyst for mutations, admin for user
management. In demo mode, anonymous reads/exports are allowed and anonymous
mutations return `403`.

| Endpoint | Description |
|---|---|
| `GET /health` | Service health, `demo_mode`, `auth_enabled`, `access_mode` |
| `POST /api/auth/login` | Log in (`{username, password}`) → bearer token + user |
| `POST /api/auth/logout` | Revoke the current bearer session |
| `GET /api/auth/me` | Current user / anonymous demo / local-open access state |
| `POST /api/auth/change-password` | Change own password; revokes other sessions |
| `GET/POST /api/users` | List/create users (admin only) |
| `PATCH/DELETE /api/users/{id}` | Change role/active state, reset password, or delete user (admin only) |
| `GET /api/cases` | List cases with artifact/flagged counts |
| `POST /api/cases` | Create a case (`{name, description}`) |
| `GET/PATCH/DELETE /api/cases/{id}` | Read, rename/redescribe, or delete a case (with its artifacts + IOCs) |
| `GET /api/stats` | Totals, counts by type, flagged/bookmarked/IOC-matched counts, ATT&CK summary, earliest/latest |
| `GET /api/artifacts` | List with filters: `type`, `search`, `flagged`, `bookmarked`, `limit`, `offset` |
| `GET /api/artifacts/{id}` | Single artifact (incl. note, bookmark, IOC matches, ATT&CK techniques) |
| `PATCH /api/artifacts/{id}` | Set analyst `note` and/or `bookmarked` |
| `GET /api/timeline` | Chronological list; optional `type`, `start`, `end` (ISO-8601) |
| `GET /api/export?format=csv\|json` | Download artifacts (same filters as `/api/artifacts`, chronological; includes notes, bookmarks, IOC matches, ATT&CK) |
| `GET /api/report` | PDF investigation report: summary, flagged findings, ATT&CK summary, IOCs, analyst notes, timeline, inventory |
| `GET /api/iocs` | List case IOCs with match counts |
| `POST /api/iocs` | Add an IOC (`{value, type?, label?, case_id?}`; type auto-detected, matched retroactively) |
| `POST /api/iocs/import` | Bulk import (`{content, case_id?}` — CSV, JSON, or one-per-line text) |
| `DELETE /api/iocs/{id}` | Remove an IOC and its matches (flags recompute) |
| `POST /api/ingest` | Multipart file upload (`file`, optional `case_id`), auto-detected and parsed |
| `POST /api/sample-data` | Generate + load the sample scenario into its case, seed sample IOCs |

### JSON import formats

For evidence exported by other tools (and for the sample scenario), nine
JSON shapes are auto-detected by entry keys. Flag rules apply to JSON
imports exactly as they do to binary parsers.

| Shape | Required keys | Optional keys |
|---|---|---|
| **Event Log** | `event_id`, `timestamp`, `target_user`, `ip_address`, `logon_type`, `workstation` | — |
| **Registry** | `timestamp`, `category` (`userassist` \| `usb` \| `run_key` \| `recent_doc`) | Category fields: `program_path`/`run_count`, `device_name`/`serial`, `value_name`/`command`/`key_path`, `filename` |
| **Jump List** | `timestamp`, `target_path` | `app_id`, `app_name`, `pinned`, `hostname`, `entry_number`, `drive_type`, `volume_label` |
| **Recycle Bin** | `timestamp` (deletion time), `original_path` | `file_size`, `format_version` |
| **ShimCache** | `timestamp` (last-modified), `executable_path` | `executed`, `cache_position` |
| **Amcache** | `timestamp`, `full_path`, `sha1` | `file_size`, `publisher`, `product_name`, `version`, `link_date` |
| **ShellBags** | `timestamp`, `folder_path` | `partial_path` |
| **$MFT** | `timestamp` ($FN creation), `file_name`, `record_number` | `full_path`, `parent_reference`, `file_size`, `in_use`, `is_directory`, `si_creation`, `fn_creation` |
| **Windows Timeline** | `timestamp`, `activity_type` | `app_name`, `display_text`, `content_uri`, `end_time` |

---

## Configuration

Backend environment variables (all optional for local use):

| Variable | Purpose |
|---|---|
| `DEMO_MODE` | `true` auto-seeds the sample case on startup and gives anonymous visitors read-only viewer access |
| `CORS_ORIGINS` | Comma-separated browser origins allowed to call the API (localhost is always allowed) |
| `MAX_UPLOAD_MB` | Evidence upload size cap (default 25; `413` above it) |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | Bootstrap the first admin when no users exist (password min. 12 characters; never commit it) |
| `EAID_DB_PATH` | SQLite database path override (default `backend/data/artifacts.db`) |
| `PORT` | Port for the container start command (`uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}`) |

Frontend: `NEXT_PUBLIC_API_URL` sets the API base URL (default
`http://localhost:8000`).

## Deployment

The live demo runs the Next.js frontend on **Vercel** and the FastAPI
backend on **Render's free tier** (`backend/Dockerfile` + `render.yaml`
Blueprint), with `DEMO_MODE=true` so the sample investigation is loaded
automatically and anonymous visitors are read-only. First visit may take
about a minute while the free backend wakes up.

Full step-by-step instructions — Render Blueprint, Vercel root directory
and environment variable, CORS wiring, admin bootstrap and a verification
checklist — are in the deployment guide:

[![Deployment guide](https://img.shields.io/badge/DEPLOY.md-Deployment_Guide-10b981?style=for-the-badge)](DEPLOY.md)

---

## Project structure

```
endpoint-artifact-intelligence-dashboard/
├── README.md
├── DEPLOY.md                # Vercel + Render deployment guide
├── render.yaml              # Render Blueprint (backend service)
├── docs/screenshots/        # dashboard screenshots used above
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py          # FastAPI application + routes
│   │   ├── auth.py          # PBKDF2 passwords, sessions, roles, throttling
│   │   ├── cli.py           # python -m app.cli ingest|sample|stats|cases
│   │   ├── models.py        # unified ArtifactRecord model
│   │   ├── db.py            # SQLite store (cases, dedupe, IOCs, stats)
│   │   ├── ingest.py        # file/directory ingest service
│   │   ├── flags.py         # cross-record flag rules (logon bursts)
│   │   ├── attack.py        # MITRE ATT&CK mapping for flag rules
│   │   ├── iocs.py          # IOC types, import parsing, matching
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
│   └── tests/               # pytest suite (parsers, flags, DB, API, auth)
└── frontend/                # Next.js dashboard
    ├── app/
    │   ├── layout.tsx       # root layout + metadata
    │   ├── page.tsx         # dashboard shell: tabs, states, actions
    │   └── globals.css      # Tailwind v4 theme (dark DFIR palette)
    ├── components/
    │   ├── Header.tsx       # title, case/auth controls, sample/upload
    │   ├── Auth.tsx         # login, users panel, change password
    │   ├── Overview.tsx     # stat cards, per-source bars, flagged list
    │   ├── Timeline.tsx     # grouped chronological timeline
    │   ├── Explorer.tsx     # search/filter/pagination table
    │   ├── ArtifactDetail.tsx  # full-record modal
    │   └── ui.tsx           # badges, flag markers, detail renderer
    └── lib/
        ├── api.ts           # typed API client (NEXT_PUBLIC_API_URL)
        └── format.ts        # timestamps, labels, per-type colours
```

---

## Tests

```bash
cd backend
python -m pytest tests/ -q
```

**109 tests** cover each parser against generated fixtures with known
ground truth (including a hand-built OLE compound file for Jump Lists,
synthetic registry hives, MAM/Xpress round-trips, byte-built $I /
ShimCache / $MFT fixtures with USA fixup, shell-item BagMRU trees, and an
ActivitiesCache.db with a live WAL), the flag rules, ingest
de-duplication, CSV/JSON/PDF export, every API endpoint, the investigator
workflow (case CRUD + isolation, older-database migration,
notes/bookmarks, the IOC lifecycle — retroactive + ingest-time matching,
import formats, removal recompute — and ATT&CK mapping), the deployment
hardening (DEMO_MODE auto-seed idempotency, CORS_ORIGINS parsing, upload
size cap, sample regeneration on a fresh clone), and authentication
(password hashing, bootstrap admin, login/logout/session expiry and
revocation, inactive users, role enforcement, demo anonymous read-only
access, local open mode, change password, user-management protections and
login throttling).

---

## Roadmap

- ✅ **Phase 1 — Core engine:** four parsers, unified model, flag rules,
  SQLite store, CLI, REST API, sample scenario, test suite.
- ✅ **Phase 2 — Dashboard:** Next.js front end — overview stats, unified
  timeline, artifact explorer with search/filters, flagged activity view,
  sample-data loader and evidence upload.
- ✅ **Phase 3 — Depth:** Jump List and Registry parsers (UserAssist,
  USBSTOR, Run keys, RecentDocs), MAM/Xpress Huffman decompression for
  Windows 10/11 Prefetch, CSV/JSON export and PDF investigation report,
  README screenshots.
- ✅ **Phase 4 — More parsers:** Recycle Bin $I, ShimCache, Amcache,
  ShellBags, $MFT (with timestomping detection) and Windows Timeline —
  twelve artifact sources in one timeline, combined hive dispatch,
  extended sample scenario (40 artifacts).
- ✅ **Phase 5 — Investigator workflow:** case management, analyst notes
  + bookmarks, IOC matching (add/import/delete, retroactive + ingest-time)
  and MITRE ATT&CK mapping for every flag rule.
- ✅ **Live demo:** backend `Dockerfile` + Render Blueprint, `DEMO_MODE`
  auto-seed, env-driven CORS and upload cap, Vercel frontend —
  see [DEPLOY.md](DEPLOY.md).
- ✅ **Phase 6 — Authentication and roles:** PBKDF2 password hashing,
  hashed bearer sessions (12-hour expiry), admin/analyst/viewer role
  enforcement, bootstrap admin from environment, login throttling,
  read-only anonymous demo access, login view, admin Users panel and
  change-password flow.
- 🔭 **Phase 7 — Ideas:** USN journal, Firefox history, Sigma-style rule
  packs, multi-host correlation across cases, audit trail.

---

## Limitations

Honest edges of the current build:

- **Parsers are fixture-tested, not yet verified against real Windows
  evidence.** The Phase 3/4 binary parsers are verified against spec-built
  fixtures (hand-built blobs, synthetic hives read back through
  python-registry) with known ground truth — testing against evidence
  files from a real Windows installation is the next validation step.
- Event Log support focuses on logon events (4624/4625/4634/4672).
- Browser support covers Chromium-based browsers (Chrome/Edge); Firefox
  (`places.sqlite`) is planned.
- Jump List AppID-to-application mapping covers only verified entries
  (currently Windows Explorer); unknown AppIDs are reported as hashes.
- Registry timestamps for USB/Run/RecentDocs come from key last-write
  times, which record the most recent change to the key, not necessarily
  the first connection/creation.
- ShimCache support covers the Windows 8/8.1/10 `00ts`/`10ts` entry
  formats; Windows 7 and earlier AppCompatCache layouts are not parsed.
  The execution flag is read from the entry data section (bit `0x2`), per
  public format research.
- Amcache legacy (Windows 8/8.1) entries extract the documented full-path
  value; other numeric values are preserved raw in the record details
  instead of being mapped speculatively.
- ShellBags decodes root-GUID, drive and file-entry shell items; other
  item types (network, known-folder, property-store items) produce partial
  paths, flagged as such in the record details. Long names inside
  file-entry extension blocks are recovered with a documented heuristic
  scan.
- $MFT parsing assumes 1024-byte records (4096 auto-detected), caps output
  at 5,000 records, and reconstructs volume-relative paths (the drive
  letter is not stored in the $MFT). The primary timestamp is $FILE_NAME
  creation, which timestomping tools cannot rewrite.
- Windows Timeline activity-type names cover the commonly documented
  values; unknown types are reported numerically.
- IOC matching is value-based (hash/IP/domain/filename) over the
  normalised record — no fuzzy matching, CIDR ranges or URL-path
  indicators. Filename IOCs match basenames and path suffixes; domain
  IOCs match subdomains.
- ATT&CK mapping is one technique per flag rule (the primary behaviour); a
  finding can still represent several techniques in a real intrusion chain.
- Authentication is intentionally small: no MFA, SSO, email password
  reset, per-case ACLs or audit trail yet. Bearer tokens are stored in
  browser local storage, so a future hardening step could move to
  HttpOnly cookies with CSRF protection.
- Login throttling is in-memory and per backend instance/client IP; behind
  some proxies, users may share an apparent IP. It slows online guessing
  but is not a substitute for a strong admin password.
- The public demo is read-only for anonymous visitors, but its fictional
  sample data and exports are intentionally public. Never upload real
  evidence to the demo.

---

## Author

**Rizwan Ahmed** — BS Software Engineering student at Mirpur University of
Science and Technology (MUST), focused on cybersecurity and digital
forensics (DFIR).

[![Portfolio](https://img.shields.io/badge/Portfolio-10b981?style=for-the-badge&logo=vercel&logoColor=white)](https://portfolio-rho-blue-12.vercel.app/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ehram0605)
[![GitHub](https://img.shields.io/badge/GitHub-Ehram28-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Ehram28)
[![Live Demo](https://img.shields.io/badge/Live_Demo-Open_Dashboard-10b981?style=for-the-badge)](https://endpoint-artifact-intelligence-dash.vercel.app)

<div align="center">

*Twelve artifacts. One timeline. Every flag explained.*

</div>
