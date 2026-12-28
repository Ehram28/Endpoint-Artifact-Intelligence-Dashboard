"""Export + PDF report tests (Phase 3)."""

from __future__ import annotations

import csv
import io
import json


def _load(client):
    response = client.post("/api/sample-data")
    assert response.status_code == 200


def test_export_csv_all_and_filtered(client):
    _load(client)

    response = client.get("/api/export", params={"format": "csv"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 40
    assert rows[0]["timestamp_utc"] <= rows[-1]["timestamp_utc"]  # chronological
    assert {r["source_type"] for r in rows} == {
        "prefetch", "lnk", "evtx", "browser", "jumplist", "registry",
        "recyclebin", "shimcache", "amcache", "shellbags", "mft",
        "win_timeline",
    }

    flagged = client.get(
        "/api/export", params={"format": "csv", "flagged": True}
    )
    flagged_rows = list(csv.DictReader(io.StringIO(flagged.text)))
    assert len(flagged_rows) == 20
    assert all(r["flagged"] == "yes" and r["flag_reasons"] for r in flagged_rows)

    registry_only = client.get(
        "/api/export", params={"format": "csv", "type": "registry"}
    )
    registry_rows = list(csv.DictReader(io.StringIO(registry_only.text)))
    assert len(registry_rows) == 5
    assert all(r["source_type"] == "registry" for r in registry_rows)

    search = client.get(
        "/api/export", params={"format": "csv", "search": "INVOICE_VIEWER"}
    )
    assert len(list(csv.DictReader(io.StringIO(search.text)))) == 7


def test_export_json(client):
    _load(client)
    response = client.get("/api/export", params={"format": "json"})
    assert response.status_code == 200
    payload = json.loads(response.text)
    assert payload["total"] == 40
    assert len(payload["items"]) == 40
    assert payload["items"][0]["source_type"] == "evtx"  # morning logon first


def test_export_rejects_bad_format(client):
    _load(client)
    response = client.get("/api/export", params={"format": "xml"})
    assert response.status_code == 422


def test_pdf_report(client):
    _load(client)
    response = client.get("/api/report")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert len(response.content) > 5_000  # real multi-section report


def test_pdf_report_empty_store(client):
    response = client.get("/api/report")
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")
