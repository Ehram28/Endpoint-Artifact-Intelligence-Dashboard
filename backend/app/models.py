"""Unified artifact model shared by every parser, the DB and the API."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from .common import isoformat_utc

SOURCE_TYPES = (
    "prefetch", "lnk", "evtx", "browser", "jumplist", "registry",
    "recyclebin", "shimcache", "amcache", "shellbags", "mft", "win_timeline",
)


@dataclass
class ArtifactRecord:
    """One normalised forensic artifact, whatever its source format."""

    source_type: str  # one of SOURCE_TYPES
    timestamp: datetime  # primary event time (UTC)
    title: str  # short human-readable summary
    details: dict = field(default_factory=dict)
    flagged: bool = False
    flag_reasons: list[str] = field(default_factory=list)
    source_file: str = ""  # original file the record came from
    id: int | None = None  # database id, set after storage

    def add_flag(self, reason: str) -> None:
        if reason not in self.flag_reasons:
            self.flag_reasons.append(reason)
        self.flagged = True

    def dedupe_key(self, source_file_hash: str) -> str:
        """Stable identity for idempotent ingest.

        Same source file bytes + same record identity => same key, so
        re-ingesting a file never creates duplicates.
        """
        identity = json.dumps(
            {
                "type": self.source_type,
                "ts": isoformat_utc(self.timestamp),
                "title": self.title,
                "details": self.details,
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(f"{source_file_hash}:{identity}".encode()).hexdigest()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source_type": self.source_type,
            "timestamp": isoformat_utc(self.timestamp),
            "title": self.title,
            "details": self.details,
            "flagged": self.flagged,
            "flag_reasons": self.flag_reasons,
            "source_file": self.source_file,
        }
