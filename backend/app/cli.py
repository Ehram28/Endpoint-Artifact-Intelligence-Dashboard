"""Command-line interface.

Usage (from backend/):
    python -m app.cli sample                 # generate + load sample data
    python -m app.cli ingest <file-or-dir>   # ingest evidence
    python -m app.cli stats                  # show database stats
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .db import ArtifactStore
from .ingest import ingest_path
from .sample import SAMPLE_DIR, generate_sample_data, load_sample_data

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "artifacts.db"


def _store() -> ArtifactStore:
    return ArtifactStore(os.environ.get("EAID_DB_PATH", str(DEFAULT_DB)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="app.cli", description="Endpoint Artifact Intelligence Dashboard"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sample_cmd = sub.add_parser("sample", help="generate and load the sample dataset")
    sample_cmd.add_argument(
        "--force", action="store_true", help="regenerate sample files first"
    )

    ingest_cmd = sub.add_parser("ingest", help="ingest an artifact file or directory")
    ingest_cmd.add_argument("path", help="file (.pf/.lnk/.evtx/.json/History) or directory")

    sub.add_parser("stats", help="print database statistics")

    args = parser.parse_args(argv)
    store = _store()
    try:
        if args.command == "sample":
            if args.force:
                generate_sample_data(SAMPLE_DIR, force=True)
            result = load_sample_data(store)
        elif args.command == "ingest":
            result = ingest_path(store, args.path)
        else:  # stats
            result = store.stats()
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
