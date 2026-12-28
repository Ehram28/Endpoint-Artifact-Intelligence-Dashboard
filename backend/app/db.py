"""SQLite storage for artifact records (stdlib sqlite3, no ORM)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .common import isoformat_utc
from .flags import flag_failed_logon_bursts
from .models import ArtifactRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    flagged INTEGER NOT NULL DEFAULT 0,
    flag_reasons TEXT NOT NULL DEFAULT '[]',
    source_file TEXT NOT NULL DEFAULT '',
    ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_timestamp ON artifacts(timestamp);
CREATE INDEX IF NOT EXISTS idx_artifacts_type ON artifacts(source_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_flagged ON artifacts(flagged);
"""


class ArtifactStore:
    """Thin wrapper around the artifacts SQLite database."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # -- writes ---------------------------------------------------------

    def insert_records(
        self, records: list[ArtifactRecord], source_file_hash: str
    ) -> tuple[int, int]:
        """Insert records, skipping duplicates. Returns (inserted, skipped)."""
        inserted = skipped = 0
        now = isoformat_utc(datetime.now(timezone.utc))
        for record in records:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO artifacts
                    (dedupe_key, source_type, timestamp, title, details,
                     flagged, flag_reasons, source_file, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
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
            else:
                skipped += 1
        self._conn.commit()
        if inserted:
            self._refresh_burst_flags()
        return inserted, skipped

    def _refresh_burst_flags(self) -> None:
        """Re-run burst detection across all stored logon failures.

        Bursts can span separate ingests, so this always looks at the
        whole table rather than just the latest batch.
        """
        rows = self._conn.execute(
            "SELECT * FROM artifacts WHERE source_type = 'evtx'"
        ).fetchall()
        records = [self._row_to_record(row) for row in rows]
        flag_failed_logon_bursts(records)
        for record in records:
            self._conn.execute(
                "UPDATE artifacts SET flagged = ?, flag_reasons = ? WHERE id = ?",
                (1 if record.flagged else 0, json.dumps(record.flag_reasons), record.id),
            )
        self._conn.commit()

    # -- reads ----------------------------------------------------------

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
        return record

    def stats(self) -> dict:
        total = self._conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        by_type = {
            row["source_type"]: row["n"]
            for row in self._conn.execute(
                "SELECT source_type, COUNT(*) AS n FROM artifacts GROUP BY source_type"
            )
        }
        flagged = self._conn.execute(
            "SELECT COUNT(*) FROM artifacts WHERE flagged = 1"
        ).fetchone()[0]
        bounds = self._conn.execute(
            "SELECT MIN(timestamp) AS earliest, MAX(timestamp) AS latest FROM artifacts"
        ).fetchone()
        return {
            "total": total,
            "by_type": by_type,
            "flagged": flagged,
            "earliest": bounds["earliest"],
            "latest": bounds["latest"],
        }

    @staticmethod
    def _filter_clauses(
        source_type: str | None,
        search: str | None,
        flagged_only: bool,
    ) -> tuple[str, list]:
        clauses, params = [], []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if flagged_only:
            clauses.append("flagged = 1")
        if search:
            clauses.append("(title LIKE ? OR details LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%"])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    def list_artifacts(
        self,
        source_type: str | None = None,
        search: str | None = None,
        flagged_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ArtifactRecord], int]:
        where, params = self._filter_clauses(source_type, search, flagged_only)
        total = self._conn.execute(
            f"SELECT COUNT(*) FROM artifacts {where}", params
        ).fetchone()[0]
        rows = self._conn.execute(
            f"SELECT * FROM artifacts {where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return [self._row_to_record(row) for row in rows], total

    def export_artifacts(
        self,
        source_type: str | None = None,
        search: str | None = None,
        flagged_only: bool = False,
    ) -> list[ArtifactRecord]:
        """All artifacts matching the explorer filters, chronological."""
        where, params = self._filter_clauses(source_type, search, flagged_only)
        rows = self._conn.execute(
            f"SELECT * FROM artifacts {where} ORDER BY timestamp ASC", params
        ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def get_artifact(self, artifact_id: int) -> ArtifactRecord | None:
        row = self._conn.execute(
            "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
        ).fetchone()
        return self._row_to_record(row) if row else None

    def timeline(
        self,
        source_type: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 500,
    ) -> list[ArtifactRecord]:
        clauses, params = [], []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if start:
            clauses.append("timestamp >= ?")
            params.append(start)
        if end:
            clauses.append("timestamp <= ?")
            params.append(end)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM artifacts {where} ORDER BY timestamp ASC LIMIT ?",
            [*params, limit],
        ).fetchall()
        return [self._row_to_record(row) for row in rows]
