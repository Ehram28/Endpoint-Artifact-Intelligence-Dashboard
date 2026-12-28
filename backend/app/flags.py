"""Explainable flag rules.

Per-record rules (suspicious paths, removable media, flagged domains)
run inside the parsers. This module holds the cross-record rule:
failed-logon bursts.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import ArtifactRecord

BURST_THRESHOLD = 3  # failed logons ...
BURST_WINDOW = timedelta(minutes=10)  # ... within this window, same user


def flag_failed_logon_bursts(records: list[ArtifactRecord]) -> int:
    """Flag 4625 events that form a burst for the same user.

    Mutates records in place; returns how many records were newly flagged
    by this rule. Safe to run repeatedly over the same set.
    """
    failures: dict[str, list[ArtifactRecord]] = defaultdict(list)
    for record in records:
        if record.source_type != "evtx":
            continue
        if record.details.get("event_id") != 4625:
            continue
        user = (record.details.get("target_user") or "unknown").lower()
        failures[user].append(record)

    newly_flagged = 0
    for user, events in failures.items():
        events.sort(key=lambda r: r.timestamp)
        for i, start in enumerate(events):
            window = [e for e in events[i:] if e.timestamp - start.timestamp <= BURST_WINDOW]
            if len(window) < BURST_THRESHOLD:
                continue
            reason = (
                f"Failed-logon burst: {len(window)} failed logons for "
                f"'{user}' within 10 minutes (possible password guessing)"
            )
            for event in window:
                # One burst reason per record, even if windows overlap.
                if any("Failed-logon burst" in r for r in event.flag_reasons):
                    continue
                was_flagged = event.flagged
                event.add_flag(reason)
                if not was_flagged:
                    newly_flagged += 1
    return newly_flagged
