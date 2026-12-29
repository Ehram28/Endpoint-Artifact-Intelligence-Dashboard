"""Unified artifact model shared by every parser, the DB and the API."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from .attack import tag_reason, techniques_for_reasons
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
    flagged: bool = False  # flagged by the explainable rules
    flag_reasons: list[str] = field(default_factory=list)
    source_file: str = ""  # original file the record came from
    id: int | None = None  # database id, set after storage
    case_id: int | None = None  # owning case, set after storage
    note: str = ""  # analyst note (Phase 5)
    bookmarked: bool = False  # analyst bookmark (Phase 5)
    # IOCs matching this record: [{id, type, value, label}] (Phase 5).
    # Populated at read time from the matches table, never by parsers.
    ioc_matches: list[dict] = field(default_factory=list)

    def add_flag(self, reason: str) -> None:
        # Reasons carry their MITRE ATT&CK technique tag, e.g. [T1110.001].
        reason = tag_reason(reason)
        if reason not in self.flag_reasons:
            self.flag_reasons.append(reason)
        self.flagged = True

    @property
    def effective_flagged(self) -> bool:
        """Rule-flagged or matched by at least one IOC."""
        return self.flagged or bool(self.ioc_matches)

    @property
    def all_flag_reasons(self) -> list[str]:
        """Rule reasons plus one distinct reason per IOC match."""
        from .iocs import ioc_flag_reason

        return [*self.flag_reasons, *(ioc_flag_reason(m) for m in self.ioc_matches)]

    def dedupe_key(self, source_file_hash: str) -> str:
        """Stable identity for idempotent ingest.

        Same source file bytes + same record identity => same key, so
        re-ingesting a file never creates duplicates. Uniqueness is
        scoped per case in the database, so the same evidence can be
        ingested into two cases independently.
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
            "case_id": self.case_id,
            "source_type": self.source_type,
            "timestamp": isoformat_utc(self.timestamp),
            "title": self.title,
            "details": self.details,
            "flagged": self.effective_flagged,
            "flag_reasons": self.all_flag_reasons,
            "attack_techniques": techniques_for_reasons(self.flag_reasons),
            "ioc_matches": self.ioc_matches,
            "note": self.note,
            "bookmarked": self.bookmarked,
            "source_file": self.source_file,
        }
