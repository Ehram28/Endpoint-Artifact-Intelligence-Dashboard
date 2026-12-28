# Endpoint Artifact Intelligence Dashboard

A digital forensics (DFIR) tool that collects Windows endpoint artifacts,
normalises them into one model, flags suspicious activity with explainable
rules, and serves everything through a REST API — ready for an
investigation dashboard front end.

Built by **Rizwan Ahmed** (BS Software Engineering, Mirpur University of
Science and Technology) as part of a DFIR portfolio. Phase 1 (this repo
state) is the Python core engine; the Next.js dashboard is Phase 2.

## What it does

| Artifact source | What is extracted |
|---|---|
| **Prefetch** (`.pf`) | Executable name + full path, run count, last run times (format versions 17/23/26/30/31), referenced files. MAM-compressed files (Windows 10/11) are detected and reported clearly. |
| **Shortcuts** (`.lnk`) | Target path, target creation/access/write times, target size, drive type, volume label + serial, working directory, arguments. |
| **Event Logs** (`.evtx` / JSON) | Logon events 4624 (success), 4625 (failed), 4634 (logoff), 4672 (special logon) with user, source IP, logon type and workstation. Real `.evtx` files are read with `python-evtx`; a JSON import format carries the same fields. |
| **Browser history** (Chrome/Edge `History`) | URL, page title, visit count, last visit time. The locked database is copied before reading, so live profiles are safe. |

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

## Architecture

```
 evidence files                backend (Python / FastAPI)              clients
 ──────────────                ──────────────────────────              ───────
  *.pf  ──┐                    ┌──────────────────────┐
  *.lnk ──┤   parsers          │  unified model       │   REST API   ┌────────────┐
  *.evtx ─┼─► (pure Python) ─► │  + flag rule engine  │ ───────────► │  Next.js   │
  History ┤                    │  + SQLite store      │   /api/...   │  dashboard │
  *.json ─┘                    └──────────────────────┘              │  (Phase 2) │
        CLI: python -m app.cli ingest / sample / stats               └────────────┘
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

### Sample scenario

The sample set tells one story across all four artifact types: user
`a.khan` on `WS-FINANCE-07` works a normal Friday and logs off — then
late at night a failed-logon burst from an external IP is followed by a
successful RDP logon, visits to file-sharing/paste sites, a suspicious
executable run from Downloads, and a shortcut to a removable USB drive.
Loading it produces **20 artifacts, 9 of them flagged**.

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
| `POST /api/ingest` | Multipart file upload, auto-detected and parsed |
| `POST /api/sample-data` | Generate + load the sample scenario |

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
│   │   ├── common.py        # FILETIME / Chrome-time conversion, path checks
│   │   ├── sample.py        # sample scenario generator (+ file writers)
│   │   └── parsers/
│   │       ├── prefetch.py  # .pf parser (v17–v31, MAM detection)
│   │       ├── lnk.py       # .lnk parser ([MS-SHLLINK])
│   │       ├── evtx.py      # .evtx (python-evtx) + JSON logon import
│   │       └── browser.py   # Chrome/Edge History parser
│   ├── sample_data/         # generated sample evidence
│   └── tests/               # pytest suite (parsers, flags, DB, API)
└── frontend/                # Phase 2 — Next.js dashboard (planned)
```

## Tests

```bash
cd backend
python -m pytest tests/ -q
```

31 tests cover each parser against generated fixtures with known ground
truth, the flag rules, ingest de-duplication, and every API endpoint.

## Roadmap

- **Phase 1 — Core engine (done):** four parsers, unified model, flag
  rules, SQLite store, CLI, REST API, sample scenario, test suite.
- **Phase 2 — Dashboard:** Next.js front end — overview stats, unified
  timeline visualisation, artifact explorer with search/filters, flagged
  activity view.
- **Phase 3 — Depth:** more parsers (Jump Lists, Registry
  UserAssist/USB history, Amcache/ShimCache), MAM/Xpress decompression
  for Windows 10/11 Prefetch, CSV/PDF investigation report export.

## Limitations (Phase 1)

- MAM-compressed Prefetch files are detected and reported, not yet
  decompressed.
- Event Log support focuses on logon events (4624/4625/4634/4672).
- Browser support covers Chromium-based browsers (Chrome/Edge);
  Firefox (`places.sqlite`) is planned.
