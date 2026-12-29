"""SQLite storage for cases, artifacts, IOCs and auth (stdlib sqlite3).

Phase 5 schema: artifacts belong to a case, carry an analyst note +
bookmark, and can match case-scoped IOCs (``artifact_ioc_matches``).
Opening a Phase 4 database migrates it in place: existing artifacts
move into a "Default case", flag reasons gain MITRE ATT&CK tags, and
the dedupe uniqueness becomes per-case. Migration is idempotent.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .attack import summarise_techniques, tag_reason
from .common import isoformat_utc
from .flags import flag_failed_logon_bursts
from .iocs import (
    IocError,
    detect_ioc_type,
    extract_indicators,
    ioc_matches_record,
    normalise_ioc,
)
from .models import ArtifactRecord

DEFAULT_CASE_NAME = "Default case"
SAMPLE_CASE_NAME = "Sample case — WS-FINANCE-07"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    dedupe_key TEXT NOT NULL,
    source_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    flagged INTEGER NOT NULL DEFAULT 0,
    flag_reasons TEXT NOT NULL DEFAULT '[]',
    source_file TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    bookmarked INTEGER NOT NULL DEFAULT 0,
    ingested_at TEXT NOT NULL,
    UNIQUE(case_id, dedupe_key)
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(case_id, ioc_type, value_norm)
);
CREATE TABLE IF NOT EXISTS artifact_ioc_matches (
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
    ioc_id INTEGER NOT NULL REFERENCES iocs(id),
    PRIMARY KEY (artifact_id, ioc_id)
);
CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_timestamp ON artifacts(timestamp);
CREATE INDEX IF NOT EXISTS idx_artifacts_type ON artifacts(source_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_flagged ON artifacts(flagged);
CREATE INDEX IF NOT EXISTS idx_iocs_case ON iocs(case_id);
CREATE INDEX IF NOT EXISTS idx_matches_ioc ON artifact_ioc_matches(ioc_id);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
"""

# Effective flag: rule-flagged OR matched by an IOC in the same case.
_EFFECTIVE_FLAGGED = (
    "(a.flagged = 1 OR EXISTS (SELECT 1 FROM artifact_ioc_matches m "
    "WHERE m.artifact_id = a.id))"
)


class CaseError(ValueError):
    """Raised for invalid case operations (duplicate name, missing case)."""


class ArtifactStore:
    """Thin wrapper around the cases/artifacts/IOCs SQLite database."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._migrate()
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self.default_case_id = self._ensure_default_case()

    def close(self) -> None:
        self._conn.close()

    # -- schema migration -------------------------------------------------

    def _table_columns(self, table: str) -> set[str]:
        return {
            row["name"]
            for row in self._conn.execute(f"PRAGMA table_info({table})")
        }

    def _migrate(self) -> None:
        """Upgrade a Phase 4 database in place (no-op when current)."""
        columns = self._table_columns("artifacts")
        if not columns or "case_id" in columns:
            return  # fresh database, or already Phase 5

        now = isoformat_utc(datetime.now(timezone.utc))
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        cursor = self._conn.execute(
            "INSERT OR IGNORE INTO cases (name, description, created_at) "
            "VALUES (?, ?, ?)",
            (
                DEFAULT_CASE_NAME,
                "Artifacts migrated from the pre-case (Phase 4) database.",
                now,
            ),
        )
        default_id = cursor.lastrowid or self._conn.execute(
            "SELECT id FROM cases WHERE name = ?", (DEFAULT_CASE_NAME,)
        ).fetchone()["id"]

        # Rebuild artifacts with case scoping + note/bookmark columns.
        self._conn.executescript(
            """
            CREATE TABLE artifacts_phase5 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL REFERENCES cases(id),
                dedupe_key TEXT NOT NULL,
                source_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                title TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '{}',
                flagged INTEGER NOT NULL DEFAULT 0,
                flag_reasons TEXT NOT NULL DEFAULT '[]',
                source_file TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                bookmarked INTEGER NOT NULL DEFAULT 0,
                ingested_at TEXT NOT NULL,
                UNIQUE(case_id, dedupe_key)
            );
            """
        )
        rows = self._conn.execute("SELECT * FROM artifacts").fetchall()
        for row in rows:
            reasons = [tag_reason(r) for r in json.loads(row["flag_reasons"])]
            self._conn.execute(
                """
                INSERT INTO artifacts_phase5
                    (id, case_id, dedupe_key, source_type, timestamp, title,
                     details, flagged, flag_reasons, source_file, note,
                     bookmarked, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, ?)
                """,
                (
                    row["id"],
                    default_id,
                    row["dedupe_key"],
                    row["source_type"],
                    row["timestamp"],
                    row["title"],
                    row["details"],
                    row["flagged"],
                    json.dumps(reasons),
                    row["source_file"],
                    row["ingested_at"],
                ),
            )
        self._conn.execute("DROP TABLE artifacts")
        self._conn.execute("ALTER TABLE artifacts_phase5 RENAME TO artifacts")
        self._conn.commit()

    def _ensure_default_case(self) -> int:
        row = self._conn.execute(
            "SELECT id FROM cases WHERE name = ?", (DEFAULT_CASE_NAME,)
        ).fetchone()
        if row:
            return row["id"]
        cursor = self._conn.execute(
            "INSERT INTO cases (name, description, created_at) VALUES (?, '', ?)",
            (DEFAULT_CASE_NAME, isoformat_utc(datetime.now(timezone.utc))),
        )
        self._conn.commit()
        return cursor.lastrowid

    def resolve_case_id(self, case_id: int | None) -> int:
        if case_id is None:
            return self.default_case_id
        row = self._conn.execute(
            "SELECT id FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            raise CaseError(f"Case {case_id} does not exist")
        return case_id

    # -- cases ------------------------------------------------------------

    @staticmethod
    def _case_to_dict(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "created_at": row["created_at"],
            "artifact_count": row["artifact_count"],
            "flagged_count": row["flagged_count"],
        }

    def list_cases(self) -> list[dict]:
        rows = self._conn.execute(
            f"""
            SELECT c.*,
                   (SELECT COUNT(*) FROM artifacts a WHERE a.case_id = c.id)
                       AS artifact_count,
                   (SELECT COUNT(*) FROM artifacts a
                     WHERE a.case_id = c.id AND {_EFFECTIVE_FLAGGED})
                       AS flagged_count
            FROM cases c ORDER BY c.id
            """
        ).fetchall()
        return [self._case_to_dict(row) for row in rows]

    def get_case(self, case_id: int) -> dict | None:
        for case in self.list_cases():
            if case["id"] == case_id:
                return case
        return None

    def create_case(self, name: str, description: str = "") -> dict:
        name = name.strip()
        if not name:
            raise CaseError("Case name must not be empty")
        try:
            cursor = self._conn.execute(
                "INSERT INTO cases (name, description, created_at) VALUES (?, ?, ?)",
                (name, description.strip(), isoformat_utc(datetime.now(timezone.utc))),
            )
            self._conn.commit()
        except sqlite3.IntegrityError as exc:
            raise CaseError(f"A case named '{name}' already exists") from exc
        return self.get_case(cursor.lastrowid)

    def get_or_create_case(self, name: str, description: str = "") -> dict:
        row = self._conn.execute(
            "SELECT id FROM cases WHERE name = ?", (name,)
        ).fetchone()
        if row:
            return self.get_case(row["id"])
        return self.create_case(name, description)

    def update_case(
        self, case_id: int, name: str | None = None, description: str | None = None
    ) -> dict:
        case = self.get_case(case_id)
        if case is None:
            raise CaseError(f"Case {case_id} does not exist")
        new_name = name.strip() if name is not None else case["name"]
        if not new_name:
            raise CaseError("Case name must not be empty")
        new_description = (
            description.strip() if description is not None else case["description"]
        )
        try:
            self._conn.execute(
                "UPDATE cases SET name = ?, description = ? WHERE id = ?",
                (new_name, new_description, case_id),
            )
            self._conn.commit()
        except sqlite3.IntegrityError as exc:
            raise CaseError(f"A case named '{new_name}' already exists") from exc
        if case["name"] == DEFAULT_CASE_NAME and new_name != DEFAULT_CASE_NAME:
            # Keep a Default case available for unscoped ingest.
            self.default_case_id = self._ensure_default_case()
        return self.get_case(case_id)

    def delete_case(self, case_id: int) -> dict:
        case = self.get_case(case_id)
        if case is None:
            raise CaseError(f"Case {case_id} does not exist")
        artifact_ids = [
            row["id"]
            for row in self._conn.execute(
                "SELECT id FROM artifacts WHERE case_id = ?", (case_id,)
            )
        ]
        if artifact_ids:
            placeholders = ",".join("?" * len(artifact_ids))
            self._conn.execute(
                f"DELETE FROM artifact_ioc_matches WHERE artifact_id IN ({placeholders})",
                artifact_ids,
            )
        self._conn.execute("DELETE FROM iocs WHERE case_id = ?", (case_id,))
        self._conn.execute("DELETE FROM artifacts WHERE case_id = ?", (case_id,))
        self._conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        self._conn.commit()
        # Invariant: a Default case always exists for unscoped ingest.
        self.default_case_id = self._ensure_default_case()
        return {
            "deleted_case_id": case_id,
            "deleted_artifacts": len(artifact_ids),
        }

    # -- artifact writes ----------------------------------------------------

    def insert_records(
        self,
        records: list[ArtifactRecord],
        source_file_hash: str,
        case_id: int | None = None,
    ) -> tuple[int, int]:
        """Insert records into a case, skipping duplicates.

        Returns (inserted, skipped). New records are matched against
        the case's IOCs, and failed-logon burst detection re-runs
        within the case.
        """
        case_id = self.resolve_case_id(case_id)
        inserted = skipped = 0
        now = isoformat_utc(datetime.now(timezone.utc))
        new_records: list[ArtifactRecord] = []
        for record in records:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO artifacts
                    (case_id, dedupe_key, source_type, timestamp, title,
                     details, flagged, flag_reasons, source_file, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    record.dedupe_key(source_file_hash),
                    record.source_type,
                    isoformat_utc(record.timestamp),
                    record.title,
                    json.dumps(record.details, default=str),
                    1 if record.flagged else 0,
                    json.dumps(record.flag_reasons),
                    record.source_file,
                    now,
                ),
            )
            if cursor.rowcount:
                inserted += 1
                record.id = cursor.lastrowid
                record.case_id = case_id
                new_records.append(record)
            else:
                skipped += 1
        self._conn.commit()
        if inserted:
            self._match_records_against_iocs(case_id, new_records)
            self._refresh_burst_flags(case_id)
        return inserted, skipped

    def _refresh_burst_flags(self, case_id: int) -> None:
        """Re-run burst detection across the case's stored logon failures.

        Bursts can span separate ingests, so this always looks at the
        whole case rather than just the latest batch.
        """
        rows = self._conn.execute(
            "SELECT * FROM artifacts WHERE case_id = ? AND source_type = 'evtx'",
            (case_id,),
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        flag_failed_logon_bursts(records)
        for record in records:
            self._conn.execute(
                "UPDATE artifacts SET flagged = ?, flag_reasons = ? WHERE id = ?",
                (1 if record.flagged else 0, json.dumps(record.flag_reasons), record.id),
            )
        self._conn.commit()

    def update_artifact(
        self,
        artifact_id: int,
        note: str | None = None,
        bookmarked: bool | None = None,
    ) -> ArtifactRecord | None:
        """Set the analyst note and/or bookmark on one artifact."""
        record = self.get_artifact(artifact_id)
        if record is None:
            return None
        if note is not None:
            record.note = note
        if bookmarked is not None:
            record.bookmarked = bookmarked
        self._conn.execute(
            "UPDATE artifacts SET note = ?, bookmarked = ? WHERE id = ?",
            (record.note, 1 if record.bookmarked else 0, artifact_id),
        )
        self._conn.commit()
        return self.get_artifact(artifact_id)

    # -- IOCs ---------------------------------------------------------------

    @staticmethod
    def _ioc_to_dict(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "case_id": row["case_id"],
            "type": row["ioc_type"],
            "value": row["value"],
            "label": row["label"],
            "created_at": row["created_at"],
            "match_count": row["match_count"],
        }

    def list_iocs(self, case_id: int | None = None) -> list[dict]:
        case_id = self.resolve_case_id(case_id)
        rows = self._conn.execute(
            """
            SELECT i.*,
                   (SELECT COUNT(*) FROM artifact_ioc_matches m
                     WHERE m.ioc_id = i.id) AS match_count
            FROM iocs i WHERE i.case_id = ? ORDER BY i.id
            """,
            (case_id,),
        ).fetchall()
        return [self._ioc_to_dict(row) for row in rows]

    def add_ioc(
        self,
        value: str,
        ioc_type: str | None = None,
        label: str = "",
        case_id: int | None = None,
    ) -> tuple[dict, bool]:
        """Add one IOC and match it retroactively. Returns (ioc, created)."""
        case_id = self.resolve_case_id(case_id)
        ioc_type = (ioc_type or detect_ioc_type(value)).lower()
        value_norm = normalise_ioc(ioc_type, value)
        cursor = self._conn.execute(
            """
            INSERT OR IGNORE INTO iocs
                (case_id, ioc_type, value, value_norm, label, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                ioc_type,
                value.strip(),
                value_norm,
                label.strip(),
                isoformat_utc(datetime.now(timezone.utc)),
            ),
        )
        created = bool(cursor.rowcount)
        self._conn.commit()
        row = self._conn.execute(
            "SELECT id FROM iocs WHERE case_id = ? AND ioc_type = ? AND value_norm = ?",
            (case_id, ioc_type, value_norm),
        ).fetchone()
        if created:
            self._match_ioc_against_case(row["id"], case_id, ioc_type, value_norm)
        ioc = next(i for i in self.list_iocs(case_id) if i["id"] == row["id"])
        return ioc, created

    def import_iocs(self, entries: list[dict], case_id: int | None = None) -> dict:
        """Bulk-add parsed IOC entries; invalid rows are reported, not fatal."""
        case_id = self.resolve_case_id(case_id)
        added = duplicates = 0
        errors: list[str] = []
        iocs: list[dict] = []
        for entry in entries:
            try:
                ioc, created = self.add_ioc(
                    entry["value"],
                    ioc_type=entry.get("type"),
                    label=entry.get("label", ""),
                    case_id=case_id,
                )
            except IocError as exc:
                errors.append(str(exc))
                continue
            if created:
                added += 1
                iocs.append(ioc)
            else:
                duplicates += 1
        return {
            "added": added,
            "duplicates": duplicates,
            "errors": errors,
            "iocs": iocs,
        }

    def delete_ioc(self, ioc_id: int) -> bool:
        """Remove an IOC and its matches (flags recompute at read time)."""
        self._conn.execute(
            "DELETE FROM artifact_ioc_matches WHERE ioc_id = ?", (ioc_id,)
        )
        cursor = self._conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
        self._conn.commit()
        return bool(cursor.rowcount)

    def _case_records(self, case_id: int) -> list[ArtifactRecord]:
        rows = self._conn.execute(
            "SELECT * FROM artifacts WHERE case_id = ?", (case_id,)
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def _match_ioc_against_case(
        self, ioc_id: int, case_id: int, ioc_type: str, value_norm: str
    ) -> int:
        matched = 0
        for record in self._case_records(case_id):
            if ioc_matches_record(ioc_type, value_norm, record):
                self._conn.execute(
                    "INSERT OR IGNORE INTO artifact_ioc_matches "
                    "(artifact_id, ioc_id) VALUES (?, ?)",
                    (record.id, ioc_id),
                )
                matched += 1
        self._conn.commit()
        return matched

    def _match_records_against_iocs(
        self, case_id: int, records: list[ArtifactRecord]
    ) -> None:
        iocs = self._conn.execute(
            "SELECT id, ioc_type, value_norm FROM iocs WHERE case_id = ?",
            (case_id,),
        ).fetchall()
        if not iocs:
            return
        for record in records:
            extracted = extract_indicators(record)
            for ioc in iocs:
                if ioc_matches_record(
                    ioc["ioc_type"], ioc["value_norm"], record, extracted
                ):
                    self._conn.execute(
                        "INSERT OR IGNORE INTO artifact_ioc_matches "
                        "(artifact_id, ioc_id) VALUES (?, ?)",
                        (record.id, ioc["id"]),
                    )
        self._conn.commit()

    # -- reads --------------------------------------------------------------

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ArtifactRecord:
        record = ArtifactRecord(
            source_type=row["source_type"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            title=row["title"],
            details=json.loads(row["details"]),
            flagged=bool(row["flagged"]),
            flag_reasons=json.loads(row["flag_reasons"]),
            source_file=row["source_file"],
        )
        record.id = row["id"]
        record.case_id = row["case_id"]
        record.note = row["note"]
        record.bookmarked = bool(row["bookmarked"])
        return record

    def _attach_ioc_matches(self, records: list[ArtifactRecord]) -> None:
        if not records:
            return
        ids = [r.id for r in records if r.id is not None]
        if not ids:
            return
        placeholders = ",".join("?" * len(ids))
        rows = self._conn.execute(
            f"""
            SELECT m.artifact_id, i.id, i.ioc_type, i.value, i.label
            FROM artifact_ioc_matches m JOIN iocs i ON i.id = m.ioc_id
            WHERE m.artifact_id IN ({placeholders})
            ORDER BY i.id
            """,
            ids,
        ).fetchall()
        by_artifact: dict[int, list[dict]] = {}
        for row in rows:
            by_artifact.setdefault(row["artifact_id"], []).append(
                {
                    "id": row["id"],
                    "type": row["ioc_type"],
                    "value": row["value"],
                    "label": row["label"],
                }
            )
        for record in records:
            record.ioc_matches = by_artifact.get(record.id, [])

    def stats(self, case_id: int | None = None) -> dict:
        case_id = self.resolve_case_id(case_id)
        total = self._conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE case_id = ?", (case_id,)
        ).fetchone()[0]
        by_type = {
            row["source_type"]: row["n"]
            for row in self._conn.execute(
                "SELECT source_type, COUNT(*) AS n FROM artifacts "
                "WHERE case_id = ? GROUP BY source_type",
                (case_id,),
            )
        }
        flagged = self._conn.execute(
            f"SELECT COUNT(*) FROM artifacts a WHERE a.case_id = ? "
            f"AND {_EFFECTIVE_FLAGGED}",
            (case_id,),
        ).fetchone()[0]
        bookmarked = self._conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE case_id = ? AND bookmarked = 1",
            (case_id,),
        ).fetchone()[0]
        ioc_matched = self._conn.execute(
            """
            SELECT COUNT(DISTINCT m.artifact_id) FROM artifact_ioc_matches m
            JOIN artifacts a ON a.id = m.artifact_id WHERE a.case_id = ?
            """,
            (case_id,),
        ).fetchone()[0]
        bounds = self._conn.execute(
            "SELECT MIN(timestamp) AS earliest, MAX(timestamp) AS latest "
            "FROM artifacts WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        # ATT&CK summary from stored rule reasons (IOC reasons excluded).
        reason_rows = self._conn.execute(
            "SELECT flag_reasons FROM artifacts WHERE case_id = ? AND flagged = 1",
            (case_id,),
        ).fetchall()
        pseudo_records = [
            ArtifactRecord(
                source_type="",
                timestamp=datetime.now(timezone.utc),
                title="",
                flag_reasons=json.loads(row["flag_reasons"]),
            )
            for row in reason_rows
        ]
        return {
            "case_id": case_id,
            "total": total,
            "by_type": by_type,
            "flagged": flagged,
            "bookmarked": bookmarked,
            "ioc_matched_artifacts": ioc_matched,
            "attack_techniques": summarise_techniques(pseudo_records),
            "earliest": bounds["earliest"],
            "latest": bounds["latest"],
        }

    @staticmethod
    def _filter_clauses(
        case_id: int,
        source_type: str | None,
        search: str | None,
        flagged_only: bool,
        bookmarked_only: bool = False,
    ) -> tuple[str, list]:
        clauses, params = ["a.case_id = ?"], [case_id]
        if source_type:
            clauses.append("a.source_type = ?")
            params.append(source_type)
        if flagged_only:
            clauses.append(_EFFECTIVE_FLAGGED)
        if bookmarked_only:
            clauses.append("a.bookmarked = 1")
        if search:
            clauses.append("(a.title LIKE ? OR a.details LIKE ? OR a.note LIKE ?)")
            params.extend([f"%{search}%"] * 3)
        return f"WHERE {' AND '.join(clauses)}", params

    def list_artifacts(
        self,
        source_type: str | None = None,
        search: str | None = None,
        flagged_only: bool = False,
        bookmarked_only: bool = False,
        limit: int = 50,
        offset: int = 0,
        case_id: int | None = None,
    ) -> tuple[list[ArtifactRecord], int]:
        case_id = self.resolve_case_id(case_id)
        where, params = self._filter_clauses(
            case_id, source_type, search, flagged_only, bookmarked_only
        )
        total = self._conn.execute(
            f"SELECT COUNT(*) FROM artifacts a {where}", params
        ).fetchone()[0]
        rows = self._conn.execute(
            f"SELECT a.* FROM artifacts a {where} "
            "ORDER BY a.timestamp DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        self._attach_ioc_matches(records)
        return records, total

    def export_artifacts(
        self,
        source_type: str | None = None,
        search: str | None = None,
        flagged_only: bool = False,
        bookmarked_only: bool = False,
        case_id: int | None = None,
    ) -> list[ArtifactRecord]:
        """All artifacts matching the explorer filters, chronological."""
        case_id = self.resolve_case_id(case_id)
        where, params = self._filter_clauses(
            case_id, source_type, search, flagged_only, bookmarked_only
        )
        rows = self._conn.execute(
            f"SELECT a.* FROM artifacts a {where} ORDER BY a.timestamp ASC", params
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        self._attach_ioc_matches(records)
        return records

    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None:
        row = self._conn.execute(
            "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
        ).fetchone()
        if row is None:
            return None
        record = self._row_to_record(row)
        self._attach_ioc_matches([record])
        return record

    def timeline(
        self,
        source_type: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 500,
        case_id: int | None = None,
    ) -> list[ArtifactRecord]:
        case_id = self.resolve_case_id(case_id)
        clauses, params = ["case_id = ?"], [case_id]
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if start:
            clauses.append("timestamp >= ?")
            params.append(start)
        if end:
            clauses.append("timestamp <= ?")
            params.append(end)
        where = f"WHERE {' AND '.join(clauses)}"
        rows = self._conn.execute(
            f"SELECT * FROM artifacts {where} ORDER BY timestamp ASC LIMIT ?",
            [*params, limit],
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        self._attach_ioc_matches(records)
        return records
