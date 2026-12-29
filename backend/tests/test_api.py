"""API tests via FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_sample_data_then_stats(client):
    response = client.post("/api/sample-data")
    assert response.status_code == 200
    body = response.json()
    assert body["inserted"] == 40
    assert body["stats"]["total"] == 40
    assert body["stats"]["flagged"] == 23  # + 3 IOC-only matches

    case_id = body["case"]["id"]
    stats = client.get("/api/stats", params={"case_id": case_id}).json()
    assert stats["by_type"] == {
        "browser": 5, "evtx": 9, "lnk": 3, "prefetch": 3,
        "registry": 5, "jumplist": 2, "recyclebin": 2, "shimcache": 2,
        "amcache": 2, "shellbags": 2, "mft": 3, "win_timeline": 2,
    }

    # Loading again must not duplicate.
    again = client.post("/api/sample-data").json()
    assert again["inserted"] == 0
    assert again["stats"]["total"] == 40


def test_artifacts_filters_and_pagination(client):
    case_id = client.post("/api/sample-data").json()["case"]["id"]

    all_items = client.get("/api/artifacts", params={"case_id": case_id}).json()
    assert all_items["total"] == 40

    prefetch = client.get("/api/artifacts", params={"type": "prefetch", "case_id": case_id}).json()
    assert prefetch["total"] == 3
    assert all(i["source_type"] == "prefetch" for i in prefetch["items"])

    flagged = client.get("/api/artifacts", params={"flagged": True, "case_id": case_id}).json()
    assert flagged["total"] == 23
    assert all(i["flagged"] and i["flag_reasons"] for i in flagged["items"])

    search = client.get("/api/artifacts", params={"search": "INVOICE_VIEWER", "case_id": case_id}).json()
    assert search["total"] == 7  # + shimcache + amcache + mft corroboration

    page = client.get("/api/artifacts", params={"limit": 5, "offset": 15, "case_id": case_id}).json()
    assert len(page["items"]) == 5 and page["total"] == 40


def test_get_single_artifact_and_404(client):
    case_id = client.post("/api/sample-data").json()["case"]["id"]
    items = client.get(
        "/api/artifacts", params={"type": "lnk", "case_id": case_id}
    ).json()["items"]
    artifact_id = items[0]["id"]
    fetched = client.get(f"/api/artifacts/{artifact_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == artifact_id

    missing = client.get("/api/artifacts/999999")
    assert missing.status_code == 404


def test_timeline_endpoint(client):
    case_id = client.post("/api/sample-data").json()["case"]["id"]
    timeline = client.get("/api/timeline", params={"case_id": case_id}).json()
    assert timeline["total"] == 40
    stamps = [i["timestamp"] for i in timeline["items"]]
    assert stamps == sorted(stamps)

    evtx_only = client.get("/api/timeline", params={"type": "evtx", "case_id": case_id}).json()
    assert evtx_only["total"] == 9

    evening = client.get(
        "/api/timeline",
        params={"start": "2026-12-18T23:00:00+00:00", "case_id": case_id},
    ).json()
    assert evening["total"] == 25


def test_ingest_upload(client, sample_dir):
    pf_file = sample_dir / "Prefetch" / "INVOICE_VIEWER.EXE-9C8D7E6F.pf"
    with pf_file.open("rb") as fh:
        response = client.post(
            "/api/ingest",
            files={"file": (pf_file.name, fh, "application/octet-stream")},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["parsed"] == 1 and body["inserted"] == 1
    assert body["file"] == pf_file.name


def test_ingest_upload_rejects_unknown(client, tmp_path):
    junk = tmp_path / "junk.xyz"
    junk.write_bytes(b"not an artifact at all")
    with junk.open("rb") as fh:
        response = client.post(
            "/api/ingest", files={"file": ("junk.xyz", fh, "application/octet-stream")}
        )
    assert response.status_code == 422
