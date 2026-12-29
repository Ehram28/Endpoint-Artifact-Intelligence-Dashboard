"""Command-line interface.

Usage (from backend/):
    python -m app.cli sample                 # generate + load sample data
    python -m app.cli ingest <file-or-dir>   # ingest evidence (Default case)
    python -m app.cli ingest <path> --case "Case name"   # into a named case
    python -m app.cli stats [--case <id-or-name>]
    python -m app.cli cases                  # list cases
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .db import ArtifactStore, CaseError
from .ingest import ingest_path
from .sample import SAMPLE_DIR, generate_sample_data, load_sample_data

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "artifacts.db"


def _store() -> ArtifactStore:
    return ArtifactStore(os.environ.get("EAID_DB_PATH", str(DEFAULT_DB)))


def _resolve_case_arg(store: ArtifactStore, value: str | None, create: bool) -> int:
    """--case accepts a numeric id or a case name."""
    if value is None:
        return store.default_case_id
    if value.isdigit():
        return store.resolve_case_id(int(value))
    if create:
        return store.get_or_create_case(value)["id"]
    for case in store.list_cases():
        if case["name"] == value:
            return case["id"]
    raise CaseError(f"No case named '{value}'")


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
    ingest_cmd.add_argument(
        "--case", default=None, help="case id or name (created if a new name)"
    )

    stats_cmd = sub.add_parser("stats", help="print database statistics")
    stats_cmd.add_argument("--case", default=None, help="case id or name")

    sub.add_parser("cases", help="list cases with artifact counts")

    args = parser.parse_args(argv)
    store = _store()
    try:
        if args.command == "sample":
            if args.force:
                generate_sample_data(SAMPLE_DIR, force=True)
            result = load_sample_data(store)
            result = {**result, "stats": store.stats(case_id=result["case"]["id"])}
        elif args.command == "ingest":
            case_id = _resolve_case_arg(store, args.case, create=True)
            result = ingest_path(store, args.path, case_id=case_id)
        elif args.command == "cases":
            result = {"items": store.list_cases()}
        else:  # stats
            case_id = _resolve_case_arg(store, args.case, create=False)
            result = store.stats(case_id=case_id)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
