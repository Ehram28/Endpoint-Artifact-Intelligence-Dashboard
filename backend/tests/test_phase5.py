"""Phase 5 tests: cases, migration, notes/bookmarks, IOCs, ATT&CK."""

from __future__ import annotations

import csv
import io
import json
import shutil
import sqlite3
import subprocess
from datetime import datetime, timezone

import pytest

from app.attack import (
    summarise_techniques,
    tag_reason,
    technique_for_reason,
    techniques_for_reasons,
)
from app.db import DEFAULT_CASE_NAME, ArtifactStore, CaseError
from app.iocs import IocError, detect_ioc_type, normalise_ioc, parse_ioc_import
from app.models import ArtifactRecord
from app.sample import load_sample_data

TS = datetime(2026, 12, 18, 23, 20, tzinfo=timezone.utc)


def _record(title="Successful logon: a.khan from 203.0.113.9", **details):
    base = {"event_id": 4624, "target_user": "a.khan", "ip_address": "203.0.113.9"}
    base.update(details)
    return ArtifactRecord(
        source_type="evtx", timestamp=TS, title=title, details=base,
        source_file="security.evtx",
    )


# ----------------------------------------------------------------------
# Cases
# ----------------------------------------------------------------------

def test_case_crud_and_isolation(store, sample_dir):
    sample_case_id = load_sample_data(store, sample_dir)["case"]["id"]

    cases = store.list_cases()
    assert [c["name"] for c in cases][0] == DEFAULT_CASE_NAME
    sample_case = next(c for c in cases if c["id"] == sample_case_id)
    assert sample_case["artifact_count"] == 40
    assert sample_case["flagged_count"] == 23

    # Default case is empty: queries are case-scoped.
    assert store.stats()["total"] == 0
    assert store.stats(case_id=sample_case_id)["total"] == 40

    case = store.create_case("Host WS-2", "second host")
    with pytest.raises(CaseError):
        store.create_case("Host WS-2")
    renamed = store.update_case(case["id"], name="Host WS-2 (renamed)")
    assert renamed["name"] == "Host WS-2 (renamed)"

    # Same evidence ingested into two cases does not dedupe across cases.
    store.insert_records([_record()], "hash-1", case_id=case["id"])
    store.insert_records([_record()], "hash-1", case_id=sample_case_id)
    assert store.stats(case_id=case["id"])["total"] == 1
    assert store.stats(case_id=sample_case_id)["total"] == 41
    # ...but re-ingesting into the same case still dedupes.
    inserted, skipped = store.insert_records(
        [_record()], "hash-1", case_id=case["id"]
    )
    assert (inserted, skipped) == (0, 1)

    deleted = store.delete_case(case["id"])
    assert deleted["deleted_artifacts"] == 1
    assert store.get_case(case["id"]) is None
    with pytest.raises(CaseError):
        store.stats(case_id=case["id"])


def test_cases_api(client):
    created = client.post("/api/cases", json={"name": "Case A"})
    assert created.status_code == 201
    case_id = created.json()["id"]
    assert client.post("/api/cases", json={"name": "Case A"}).status_code == 409

    listing = client.get("/api/cases").json()
    assert listing["default_case_id"] is not None
    assert any(c["id"] == case_id for c in listing["items"])

    patched = client.patch(f"/api/cases/{case_id}", json={"description": "d"})
    assert patched.json()["description"] == "d"
    assert client.get("/api/cases/999999").status_code == 404
    assert client.get("/api/stats", params={"case_id": 999999}).status_code == 404

    assert client.delete(f"/api/cases/{case_id}").status_code == 200
    assert client.delete(f"/api/cases/{case_id}").status_code == 404


# ----------------------------------------------------------------------
# Migration from a Phase 4 database
# ----------------------------------------------------------------------

_PHASE4_SCHEMA = """
CREATE TABLE artifacts (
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
"""


def test_phase4_database_migrates(tmp_path):
    db_path = tmp_path / "phase4.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(_PHASE4_SCHEMA)
    conn.execute(
        "INSERT INTO artifacts (dedupe_key, source_type, timestamp, title,"
        " details, flagged, flag_reasons, source_file, ingested_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "key-1", "evtx", "2026-12-18T23:14:00+00:00",
            "Failed logon: a.khan from 203.0.113.9",
            json.dumps({"event_id": 4625, "ip_address": "203.0.113.9"}),
            1,
            json.dumps([
                "Failed-logon burst: 4 failed logons for 'a.khan' "
                "within 10 minutes (possible password guessing)"
            ]),
            "security.evtx", "2026-12-18T23:30:00+00:00",
        ),
    )
    conn.execute(
        "INSERT INTO artifacts (dedupe_key, source_type, timestamp, title,"
        " details, flagged, flag_reasons, source_file, ingested_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "key-2", "browser", "2026-12-18T10:00:00+00:00",
            "Visited example", json.dumps({"domain": "example.com"}),
            0, "[]", "History", "2026-12-18T23:30:00+00:00",
        ),
    )
    conn.commit()
    conn.close()

    store = ArtifactStore(db_path)
    try:
        cases = store.list_cases()
        assert len(cases) == 1 and cases[0]["name"] == DEFAULT_CASE_NAME
        assert cases[0]["artifact_count"] == 2

        records, total = store.list_artifacts(flagged_only=True)
        assert total == 1
        # Legacy reason gained its ATT&CK tag during migration.
        assert records[0].flag_reasons[0].endswith("[T1110.001]")
        assert records[0].note == "" and records[0].bookmarked is False
        assert records[0].case_id == cases[0]["id"]
    finally:
        store.close()

    # Reopening is a no-op (idempotent migration).
    store = ArtifactStore(db_path)
    try:
        assert store.stats()["total"] == 2
        assert len(store.list_cases()) == 1
    finally:
        store.close()


# ----------------------------------------------------------------------
# Analyst notes + bookmarks
# ----------------------------------------------------------------------

def test_notes_and_bookmarks(store, sample_dir):
    case_id = load_sample_data(store, sample_dir)["case"]["id"]
    records, _ = store.list_artifacts(case_id=case_id, limit=1)
    artifact_id = records[0].id

    updated = store.update_artifact(
        artifact_id, note="Corroborate with VPN logs", bookmarked=True
    )
    assert updated.note == "Corroborate with VPN logs"
    assert updated.bookmarked is True

    bookmarked, total = store.list_artifacts(
        bookmarked_only=True, case_id=case_id
    )
    assert total == 1 and bookmarked[0].id == artifact_id
    assert store.stats(case_id=case_id)["bookmarked"] == 1

    # Notes are searchable; clearing works.
    hits, total = store.list_artifacts(search="VPN logs", case_id=case_id)
    assert total == 1
    store.update_artifact(artifact_id, note="", bookmarked=False)
    assert store.stats(case_id=case_id)["bookmarked"] == 0
    assert store.update_artifact(999_999, note="x") is None


def test_notes_bookmarks_api_and_export(client):
    case_id = client.post("/api/sample-data").json()["case"]["id"]
    item = client.get(
        "/api/artifacts", params={"case_id": case_id, "limit": 1}
    ).json()["items"][0]

    patched = client.patch(
        f"/api/artifacts/{item['id']}",
        json={"note": "Key finding", "bookmarked": True},
    )
    assert patched.status_code == 200
    assert patched.json()["note"] == "Key finding"
    assert patched.json()["bookmarked"] is True
    assert client.patch("/api/artifacts/999999", json={"note": "x"}).status_code == 404

    bookmarked = client.get(
        "/api/artifacts", params={"case_id": case_id, "bookmarked": True}
    ).json()
    assert bookmarked["total"] == 1

    exported = client.get(
        "/api/export",
        params={"format": "csv", "case_id": case_id, "bookmarked": True},
    )
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    assert len(rows) == 1
    assert rows[0]["note"] == "Key finding"
    assert rows[0]["bookmarked"] == "yes"
    assert "attack_techniques" in rows[0] and "ioc_matches" in rows[0]


# ----------------------------------------------------------------------
# IOC lifecycle
# ----------------------------------------------------------------------

def test_ioc_retroactive_match_and_removal(store):
    store.insert_records([_record()], "hash-1")
    assert store.stats()["flagged"] == 0

    ioc, created = store.add_ioc("203.0.113.9", label="known bad")
    assert created and ioc["type"] == "ip" and ioc["match_count"] == 1
    assert store.stats()["flagged"] == 1
    assert store.stats()["ioc_matched_artifacts"] == 1

    records, total = store.list_artifacts(flagged_only=True)
    assert total == 1
    assert records[0].all_flag_reasons == [
        "IOC match: ip '203.0.113.9' — known bad"
    ]
    assert records[0].ioc_matches[0]["value"] == "203.0.113.9"

    # Duplicate add is a no-op.
    _, created_again = store.add_ioc("203.0.113.9")
    assert created_again is False

    # Removal recomputes: the artifact un-flags.
    assert store.delete_ioc(ioc["id"]) is True
    assert store.stats()["flagged"] == 0
    assert store.delete_ioc(ioc["id"]) is False


def test_ioc_match_at_ingest(store):
    store.add_ioc("203.0.113.9", label="watchlist")
    store.insert_records([_record()], "hash-1")
    records, _ = store.list_artifacts()
    assert records[0].effective_flagged
    assert records[0].ioc_matches[0]["label"] == "watchlist"


def test_ioc_types_and_validation(store):
    assert detect_ioc_type("a" * 40) == "sha1"
    assert detect_ioc_type("b" * 32) == "md5"
    assert detect_ioc_type("203.0.113.9") == "ip"
    assert detect_ioc_type("evil.example.com") == "domain"
    assert detect_ioc_type("https://evil.example.com/x") == "domain"
    assert detect_ioc_type("INVOICE_VIEWER.EXE") == "filename"
    assert normalise_ioc("domain", "https://Evil.Example.COM/path") == (
        "evil.example.com"
    )
    with pytest.raises(IocError):
        normalise_ioc("sha1", "not-a-hash")
    with pytest.raises(IocError):
        store.add_ioc("999.1.1.1", ioc_type="ip")


def test_ioc_domain_subdomain_and_filename_matching(store):
    browser = ArtifactRecord(
        source_type="browser", timestamp=TS, title="Visited files",
        details={"url": "https://cdn.evil.example.com/a.zip",
                 "domain": "cdn.evil.example.com"},
    )
    prefetch = ArtifactRecord(
        source_type="prefetch", timestamp=TS,
        title="INVOICE_VIEWER.EXE executed",
        details={"executable_path": r"C:\Users\a.khan\Downloads\INVOICE_VIEWER.EXE"},
    )
    store.insert_records([browser, prefetch], "hash-2")
    domain_ioc, _ = store.add_ioc("evil.example.com")
    assert domain_ioc["match_count"] == 1  # subdomain matches parent domain
    file_ioc, _ = store.add_ioc("invoice_viewer.exe")
    assert file_ioc["match_count"] == 1


def test_ioc_import_formats(store):
    csv_text = "type,value,label\nip,203.0.113.9,csv ip\ndomain,evil.example.com,\n"
    result = store.import_iocs(parse_ioc_import(csv_text))
    assert result["added"] == 2 and result["errors"] == []

    json_text = json.dumps([{"value": "198.51.100.7", "label": "json ip"}, "a" * 40])
    result = store.import_iocs(parse_ioc_import(json_text))
    assert result["added"] == 2

    text = "# comment\n192.0.2.55 # plain text ip\nbad-hash-row\n"
    entries = parse_ioc_import(text)
    assert entries[0]["value"] == "192.0.2.55"
    result = store.import_iocs(entries)
    assert result["added"] == 2  # ip + filename fallback

    with pytest.raises(IocError):
        parse_ioc_import("   ")


def test_iocs_api(client):
    case_id = client.post("/api/sample-data").json()["case"]["id"]

    iocs = client.get("/api/iocs", params={"case_id": case_id}).json()["items"]
    assert len(iocs) == 3  # seeded sample IOCs
    assert {i["type"] for i in iocs} == {"ip", "domain", "sha1"}
    assert all("Sample IOC" in i["label"] for i in iocs)
    ip_ioc = next(i for i in iocs if i["type"] == "ip")
    assert ip_ioc["match_count"] == 7

    created = client.post(
        "/api/iocs",
        json={"value": "INVOICE_VIEWER.EXE", "label": "dropper", "case_id": case_id},
    )
    assert created.status_code == 201
    assert created.json()["type"] == "filename"
    assert created.json()["match_count"] >= 3

    bad = client.post(
        "/api/iocs", json={"value": "nope", "type": "sha1", "case_id": case_id}
    )
    assert bad.status_code == 422

    imported = client.post(
        "/api/iocs/import",
        json={"content": "203.0.113.200\n198.51.100.200", "case_id": case_id},
    )
    assert imported.json()["added"] == 2

    assert client.delete(f"/api/iocs/{created.json()['id']}").status_code == 200
    assert client.delete("/api/iocs/999999").status_code == 404


def test_sample_load_idempotent_with_iocs(store, sample_dir):
    first = load_sample_data(store, sample_dir)
    second = load_sample_data(store, sample_dir)
    assert first["case"]["id"] == second["case"]["id"]
    assert second["inserted"] == 0
    assert len(store.list_iocs(first["case"]["id"])) == 3
    stats = store.stats(case_id=first["case"]["id"])
    assert stats["total"] == 40 and stats["flagged"] == 23
    assert stats["ioc_matched_artifacts"] == 9


# ----------------------------------------------------------------------
# MITRE ATT&CK mapping
# ----------------------------------------------------------------------

def test_attack_mapping():
    cases = {
        "Failed-logon burst: 4 failed logons": "T1110.001",
        "Autostart (Run key) entry points to a user-writable location": "T1547.001",
        "Possible timestomping: $SI creation": "T1070.006",
        "Archive deleted from a user documents folder": "T1070.004",
        "USB mass-storage device connected (SanDisk)": "T1052.001",
        "Shortcut target is on removable media": "T1052.001",
        "Visit to x, a file-sharing/paste site": "T1567.002",
        "INVOICE_VIEWER.EXE executed from a suspicious location": "T1204.002",
        "Amcache records no publisher for this binary": "T1036",
        "IOC match: ip '203.0.113.9'": None,
    }
    for reason, expected in cases.items():
        assert technique_for_reason(reason) == expected, reason

    tagged = tag_reason("Failed-logon burst: 4 failed logons")
    assert tagged.endswith("[T1110.001]")
    assert tag_reason(tagged) == tagged  # idempotent

    techniques = techniques_for_reasons([tagged, tagged])
    assert [t["id"] for t in techniques] == ["T1110.001"]
    assert techniques[0]["tactic"] == "Credential Access"


def test_attack_summary_in_stats_and_records(store, sample_dir):
    case_id = load_sample_data(store, sample_dir)["case"]["id"]
    stats = store.stats(case_id=case_id)
    by_id = {t["id"]: t["count"] for t in stats["attack_techniques"]}
    assert by_id["T1110.001"] == 4  # four failed logons
    assert by_id["T1547.001"] == 1  # Run key
    assert by_id["T1070.006"] == 1  # timestomped updater.exe
    assert by_id["T1052.001"] >= 3  # USB + removable shortcut/jumplist/shellbags
    assert by_id["T1567.002"] == 2  # mega + pastebin visits

    flagged, _ = store.list_artifacts(
        flagged_only=True, case_id=case_id, limit=500
    )
    rule_flagged = [r for r in flagged if r.flagged]
    assert all(
        any(reason.rstrip().endswith("]") for reason in r.flag_reasons)
        for r in rule_flagged
    )
    burst = next(r for r in flagged if "Failed-logon burst" in r.all_flag_reasons[0])
    assert burst.to_dict()["attack_techniques"][0]["id"] == "T1110.001"


def test_summarise_techniques_counts_per_artifact():
    record = _record()
    record.add_flag("Failed-logon burst: 4 failed logons")
    record.add_flag("Failed-logon burst: 5 failed logons")
    summary = summarise_techniques([record])
    assert summary[0]["id"] == "T1110.001" and summary[0]["count"] == 1


# ----------------------------------------------------------------------
# PDF report sections
# ----------------------------------------------------------------------

def _pdf_text(content: bytes, tmp_path) -> str | None:
    pdf_path = tmp_path / "report.pdf"
    pdf_path.write_bytes(content)
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        result = subprocess.run(
            [pdftotext, str(pdf_path), "-"], capture_output=True, text=True
        )
        if result.returncode == 0:
            return result.stdout
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(content))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    except Exception:
        return None


def test_pdf_report_phase5_sections(client, tmp_path):
    case_id = client.post("/api/sample-data").json()["case"]["id"]
    item = client.get(
        "/api/artifacts", params={"case_id": case_id, "limit": 1}
    ).json()["items"][0]
    client.patch(
        f"/api/artifacts/{item['id']}",
        json={"note": "Analyst note for the report", "bookmarked": True},
    )

    response = client.get("/api/report", params={"case_id": case_id})
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")
    text = _pdf_text(response.content, tmp_path)
    if text is None:
        pytest.skip("no PDF text extractor available")
    assert "Sample case" in text
    assert "MITRE ATT&CK Techniques Observed" in text
    assert "T1110.001" in text
    assert "Indicators of Compromise" in text
    assert "Analyst Notes" in text
    assert "Analyst note for the report" in text
    assert "IOC match:" in text
