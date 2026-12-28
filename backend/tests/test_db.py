"""Storage + ingest tests, including dedupe and burst refresh."""

from __future__ import annotations

from app.ingest import ingest_path
from app.sample import load_sample_data


def test_sample_load_stats(store, sample_dir):
    result = load_sample_data(store, sample_dir)
    assert result["inserted"] == 27
    assert result["errors"] == []

    stats = store.stats()
    assert stats["total"] == 27
    assert stats["by_type"] == {
        "browser": 5, "evtx": 9, "lnk": 3, "prefetch": 3,
        "registry": 5, "jumplist": 2,
    }
    assert stats["flagged"] == 13
    assert stats["earliest"] == "2026-12-18T08:57:00+00:00"
    assert stats["latest"] == "2026-12-18T23:52:00+00:00"


def test_reingest_is_deduped(store, sample_dir):
    first = ingest_path(store, sample_dir)
    second = ingest_path(store, sample_dir)
    assert first["inserted"] == 27
    assert second["inserted"] == 0
    assert second["skipped_duplicates"] == 27
    assert store.stats()["total"] == 27


def test_list_filters(store, sample_dir):
    load_sample_data(store, sample_dir)

    prefetch, total = store.list_artifacts(source_type="prefetch")
    assert total == 3 and all(r.source_type == "prefetch" for r in prefetch)

    flagged, total = store.list_artifacts(flagged_only=True)
    assert total == 13 and all(r.flagged for r in flagged)

    hits, total = store.list_artifacts(search="INVOICE_VIEWER")
    assert total == 4  # prefetch + shortcut + userassist + recentdocs

    page, total = store.list_artifacts(limit=5, offset=5)
    assert total == 27 and len(page) == 5


def test_timeline_is_chronological(store, sample_dir):
    load_sample_data(store, sample_dir)
    timeline = store.timeline()
    assert len(timeline) == 27
    timestamps = [r.timestamp for r in timeline]
    assert timestamps == sorted(timestamps)
    assert timeline[0].details["event_id"] == 4624  # morning logon first

    evening = store.timeline(start="2026-12-18T23:00:00+00:00")
    assert len(evening) == 17  # everything from the 23:14 burst onwards

    only_evtx = store.timeline(source_type="evtx")
    assert len(only_evtx) == 9


def test_get_artifact_round_trip(store, sample_dir):
    load_sample_data(store, sample_dir)
    records, _ = store.list_artifacts(search="OUTLOOK", source_type="prefetch")
    assert len(records) == 1
    fetched = store.get_artifact(records[0].id)
    assert fetched is not None
    assert fetched.details["executable"] == "OUTLOOK.EXE"
    assert store.get_artifact(999_999) is None
