"""Storage + ingest tests, including dedupe and burst refresh."""

from __future__ import annotations

from app.ingest import ingest_path
from app.sample import load_sample_data


def test_sample_load_stats(store, sample_dir):
    result = load_sample_data(store, sample_dir)
    assert result["inserted"] == 40
    assert result["errors"] == []

    stats = store.stats(case_id=result["case"]["id"])
    assert stats["total"] == 40
    assert stats["by_type"] == {
        "browser": 5, "evtx": 9, "lnk": 3, "prefetch": 3,
        "registry": 5, "jumplist": 2, "recyclebin": 2, "shimcache": 2,
        "amcache": 2, "shellbags": 2, "mft": 3, "win_timeline": 2,
    }
    assert stats["flagged"] == 23  # 20 rule-flagged + 3 IOC-only
    assert stats["earliest"] == "2026-12-18T08:57:00+00:00"
    assert stats["latest"] == "2026-12-18T23:52:00+00:00"


def test_reingest_is_deduped(store, sample_dir):
    first = ingest_path(store, sample_dir)
    second = ingest_path(store, sample_dir)
    assert first["inserted"] == 40
    assert second["inserted"] == 0
    assert second["skipped_duplicates"] == 40
    assert store.stats()["total"] == 40


def test_list_filters(store, sample_dir):
    case_id = load_sample_data(store, sample_dir)["case"]["id"]

    prefetch, total = store.list_artifacts(source_type="prefetch", case_id=case_id)
    assert total == 3 and all(r.source_type == "prefetch" for r in prefetch)

    flagged, total = store.list_artifacts(flagged_only=True, case_id=case_id)
    assert total == 23 and all(r.effective_flagged for r in flagged)

    hits, total = store.list_artifacts(search="INVOICE_VIEWER", case_id=case_id)
    assert total == 7  # + shimcache + amcache + mft corroboration

    page, total = store.list_artifacts(limit=5, offset=5, case_id=case_id)
    assert total == 40 and len(page) == 5


def test_timeline_is_chronological(store, sample_dir):
    case_id = load_sample_data(store, sample_dir)["case"]["id"]
    timeline = store.timeline(case_id=case_id)
    assert len(timeline) == 40
    timestamps = [r.timestamp for r in timeline]
    assert timestamps == sorted(timestamps)
    assert timeline[0].details["event_id"] == 4624  # morning logon first

    evening = store.timeline(start="2026-12-18T23:00:00+00:00", case_id=case_id)
    assert len(evening) == 25  # everything from the 23:14 burst onwards

    only_evtx = store.timeline(source_type="evtx", case_id=case_id)
    assert len(only_evtx) == 9


def test_get_artifact_round_trip(store, sample_dir):
    case_id = load_sample_data(store, sample_dir)["case"]["id"]
    records, _ = store.list_artifacts(
        search="OUTLOOK", source_type="prefetch", case_id=case_id
    )
    assert len(records) == 1
    fetched = store.get_artifact(records[0].id)
    assert fetched is not None
    assert fetched.details["executable"] == "OUTLOOK.EXE"
    assert store.get_artifact(999_999) is None
