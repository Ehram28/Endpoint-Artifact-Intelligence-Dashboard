"""Deployment hardening: DEMO_MODE auto-seed, CORS env, upload cap.

These cover the live-demo configuration (see DEPLOY.md). Local
behaviour must stay unchanged when no env vars are set.
"""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.db import SAMPLE_CASE_NAME
from app.main import create_app, max_upload_bytes, parse_cors_origins
from app.sample import generate_sample_data


# -- CORS_ORIGINS parsing -------------------------------------------------


def test_parse_cors_origins():
    assert parse_cors_origins(None) == []
    assert parse_cors_origins("") == []
    assert parse_cors_origins("https://demo.vercel.app") == [
        "https://demo.vercel.app"
    ]
    assert parse_cors_origins(
        " https://a.vercel.app/ , https://b.example.com ,, "
    ) == ["https://a.vercel.app", "https://b.example.com"]


def test_cors_env_origin_allowed_localhost_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("CORS_ORIGINS", "https://demo.vercel.app")
    app = create_app(db_path=tmp_path / "cors.db")
    with TestClient(app) as client:
        deployed = client.get(
            "/health", headers={"Origin": "https://demo.vercel.app"}
        )
        assert (
            deployed.headers["access-control-allow-origin"]
            == "https://demo.vercel.app"
        )
        local = client.get(
            "/health", headers={"Origin": "http://localhost:3000"}
        )
        assert (
            local.headers["access-control-allow-origin"]
            == "http://localhost:3000"
        )
        stranger = client.get(
            "/health", headers={"Origin": "https://evil.example.com"}
        )
        assert "access-control-allow-origin" not in stranger.headers


def test_cors_default_is_localhost_only(tmp_path, monkeypatch):
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    app = create_app(db_path=tmp_path / "cors-default.db")
    with TestClient(app) as client:
        local = client.get(
            "/health", headers={"Origin": "http://localhost:3000"}
        )
        assert (
            local.headers["access-control-allow-origin"]
            == "http://localhost:3000"
        )
        deployed = client.get(
            "/health", headers={"Origin": "https://demo.vercel.app"}
        )
        assert "access-control-allow-origin" not in deployed.headers


# -- DEMO_MODE auto-seed ----------------------------------------------------


def _sample_case(client) -> dict | None:
    cases = client.get("/api/cases").json()["items"]
    return next((c for c in cases if c["name"] == SAMPLE_CASE_NAME), None)


def test_demo_mode_auto_seeds_sample_case(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    db_path = tmp_path / "demo.db"
    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        assert client.get("/health").json()["demo_mode"] is True
        sample_case = _sample_case(client)
        assert sample_case is not None
        stats = client.get(
            "/api/stats", params={"case_id": sample_case["id"]}
        ).json()
        assert stats["total"] == 40
        assert stats["flagged"] == 23
        assert stats["ioc_matched_artifacts"] == 9

    # Restart against the same DB: no duplicate seeding.
    app = create_app(db_path=db_path)
    with TestClient(app) as client:
        sample_case = _sample_case(client)
        stats = client.get(
            "/api/stats", params={"case_id": sample_case["id"]}
        ).json()
        assert stats["total"] == 40
        assert stats["flagged"] == 23


def test_demo_mode_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    app = create_app(db_path=tmp_path / "local.db")
    with TestClient(app) as client:
        assert client.get("/health").json()["demo_mode"] is False
        assert _sample_case(client) is None


# -- Upload size cap ---------------------------------------------------------


def test_max_upload_bytes_env(monkeypatch):
    monkeypatch.delenv("MAX_UPLOAD_MB", raising=False)
    assert max_upload_bytes() == 25 * 1024 * 1024
    monkeypatch.setenv("MAX_UPLOAD_MB", "5")
    assert max_upload_bytes() == 5 * 1024 * 1024
    monkeypatch.setenv("MAX_UPLOAD_MB", "not-a-number")
    assert max_upload_bytes() == 25 * 1024 * 1024
    monkeypatch.setenv("MAX_UPLOAD_MB", "0")
    assert max_upload_bytes() == 25 * 1024 * 1024


def test_oversized_upload_rejected_413(client, monkeypatch):
    # ~1 KB cap so the test payload stays small.
    monkeypatch.setenv("MAX_UPLOAD_MB", "0.001")
    big = b"x" * 4096
    response = client.post(
        "/api/ingest",
        files={"file": ("big.json", big, "application/json")},
    )
    assert response.status_code == 413
    assert "too large" in response.json()["detail"].lower()


def test_upload_under_cap_still_ingests(client, monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_MB", "0.001")
    payload = json.dumps(
        [
            {
                "event_id": 4624,
                "timestamp": "2026-12-18T09:00:00+00:00",
                "target_user": "a.khan",
                "ip_address": "-",
                "logon_type": 2,
                "workstation": "WS-FINANCE-07",
            }
        ]
    ).encode()
    assert len(payload) < 1024
    response = client.post(
        "/api/ingest",
        files={"file": ("logon_events.json", payload, "application/json")},
    )
    assert response.status_code == 200
    assert response.json()["inserted"] == 1


# -- Sample regeneration on a fresh clone ------------------------------------


def test_missing_sample_binaries_regenerated(tmp_path):
    """Fresh clone has only the JSON sample sets; binaries must rebuild."""
    base = generate_sample_data(tmp_path / "sample_data", force=True)
    json_before = (base / "logon_events.json").read_bytes()

    # Simulate a fresh clone / container: delete every binary file.
    for binary in [
        base / "History",
        *sorted((base / "Prefetch").glob("*.pf")),
        *sorted((base / "Recent").glob("*.lnk")),
    ]:
        binary.unlink()

    generate_sample_data(base)  # no force: only missing files rebuilt
    assert (base / "History").exists()
    assert len(list((base / "Prefetch").glob("*.pf"))) == 3
    assert len(list((base / "Recent").glob("*.lnk"))) == 3
    # Existing files untouched, so dedupe hashes stay stable.
    assert (base / "logon_events.json").read_bytes() == json_before
