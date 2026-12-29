"""CSV / JSON export of artifact records (explorer filters respected)."""

from __future__ import annotations

import csv
import io
import json

from .attack import techniques_for_reasons
from .common import isoformat_utc
from .models import ArtifactRecord

CSV_FIELDS = [
    "id",
    "case_id",
    "timestamp_utc",
    "source_type",
    "title",
    "flagged",
    "flag_reasons",
    "attack_techniques",
    "ioc_matches",
    "bookmarked",
    "note",
    "source_file",
    "details",
]


def records_to_csv(records: list[ArtifactRecord]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for record in records:
        writer.writerow(
            {
                "id": record.id if record.id is not None else "",
                "case_id": record.case_id if record.case_id is not None else "",
                "timestamp_utc": isoformat_utc(record.timestamp),
                "source_type": record.source_type,
                "title": record.title,
                "flagged": "yes" if record.effective_flagged else "no",
                "flag_reasons": " | ".join(record.all_flag_reasons),
                "attack_techniques": " | ".join(
                    f"{t['id']} {t['name']}"
                    for t in techniques_for_reasons(record.flag_reasons)
                ),
                "ioc_matches": " | ".join(
                    f"{m['type']}:{m['value']}" for m in record.ioc_matches
                ),
                "bookmarked": "yes" if record.bookmarked else "no",
                "note": record.note,
                "source_file": record.source_file,
                "details": json.dumps(record.details, default=str, sort_keys=True),
            }
        )
    return buffer.getvalue()


def records_to_json(records: list[ArtifactRecord]) -> str:
    return json.dumps(
        {
            "total": len(records),
            "items": [record.to_dict() for record in records],
        },
        indent=2,
        default=str,
    )
