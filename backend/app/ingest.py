"""Ingest service: files/directories -> parsers -> store."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .db import ArtifactStore
from .parsers import detect_and_parse

_KNOWN_SUFFIXES = {
    ".pf",
    ".lnk",
    ".evtx",
    ".json",
    ".sqlite",
    ".db",
    ".automaticdestinations-ms",
    ".customdestinations-ms",
    ".dat",
    ".hive",
    ".hve",
    ".mft",
}
_HIVE_NAMES = {"ntuser.dat", "system", "software", "sam", "security", "usrclass.dat"}
_SPECIAL_NAMES = {"$mft", "amcache.hve", "activitiescache.db"}


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ingest_file(
    store: ArtifactStore, path: str | Path, case_id: int | None = None
) -> dict:
    """Parse and store one evidence file into a case (default: Default case)."""
    path = Path(path)
    records = detect_and_parse(path)
    inserted, skipped = store.insert_records(
        records, _file_hash(path), case_id=case_id
    )
    return {
        "file": str(path),
        "case_id": store.resolve_case_id(case_id),
        "parsed": len(records),
        "inserted": inserted,
        "skipped_duplicates": skipped,
    }


def ingest_path(
    store: ArtifactStore, path: str | Path, case_id: int | None = None
) -> dict:
    """Ingest a single file or every recognised artifact in a directory."""
    path = Path(path)
    if path.is_file():
        summary = ingest_file(store, path, case_id=case_id)
        return {**summary, "files": 1, "errors": []}

    if not path.is_dir():
        raise FileNotFoundError(f"No such file or directory: {path}")

    totals = {"files": 0, "parsed": 0, "inserted": 0, "skipped_duplicates": 0}
    errors: list[str] = []
    for candidate in sorted(p for p in path.rglob("*") if p.is_file()):
        if (
            candidate.suffix.lower() not in _KNOWN_SUFFIXES
            and candidate.name != "History"
            and candidate.name.lower() not in _HIVE_NAMES
            and candidate.name.lower() not in _SPECIAL_NAMES
            and not candidate.name.lower().startswith("$i")
        ):
            continue
        try:
            result = ingest_file(store, candidate, case_id=case_id)
        except (ValueError, OSError) as exc:
            errors.append(str(exc))
            continue
        totals["files"] += 1
        totals["parsed"] += result["parsed"]
        totals["inserted"] += result["inserted"]
        totals["skipped_duplicates"] += result["skipped_duplicates"]
    return {**totals, "case_id": store.resolve_case_id(case_id), "errors": errors}
