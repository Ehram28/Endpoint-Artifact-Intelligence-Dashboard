"""Phase 6 authentication, sessions, roles and access-mode tests."""

from __future__ import annotations

import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.auth import hash_password, verify_password
from app.db import ArtifactStore
from app.main import create_app

ADMIN_PASSWORD = "AdminPassword123!"
ANALYST_PASSWORD = "AnalystPassword123!"
VIEWER_PASSWORD = "ViewerPassword123!"


def make_client(tmp_path, monkeypatch, **env):
    for key in ("DEMO_MODE", "ADMIN_USERNAME", "ADMIN_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    app = create_app(db_path=tmp_path / "auth-test.db")
    return TestClient(app)


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def login(client: TestClient, username: str, password: str) -> str:
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def bootstrapped_client(tmp_path, monkeypatch, **env):
    return make_client(
        tmp_path,
        monkeypatch,
        ADMIN_USERNAME="admin",
        ADMIN_PASSWORD=ADMIN_PASSWORD,
        **env,
    )


def create_user(client, admin_token, username, password, role):
    response = client.post(
        "/api/users",
        headers=auth_headers(admin_token),
        json={"username": username, "password": password, "role": role},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_password_hashing_uses_unique_salts_and_verifies():
    first = hash_password("CorrectHorseBatteryStaple")
    second = hash_password("CorrectHorseBatteryStaple")
    assert first != second
    assert first.startswith("pbkdf2_sha256$600000$")
    assert verify_password("CorrectHorseBatteryStaple", first)
    assert not verify_password("wrong-password", first)
    assert not verify_password("CorrectHorseBatteryStaple", "not-a-hash")


def test_local_open_mode_is_unchanged_without_users(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["auth_enabled"] is False
    assert health.json()["access_mode"] == "open_local"

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["authenticated"] is False
    assert me.json()["can_mutate"] is True

    created = client.post("/api/cases", json={"name": "Local case"})
    assert created.status_code == 201
    # User management is not exposed as an anonymous admin surface.
    assert client.get("/api/users").status_code == 401


def test_bootstrap_admin_login_me_and_logout_revocation(tmp_path, monkeypatch):
    client = bootstrapped_client(tmp_path, monkeypatch)
    assert client.get("/health").json()["auth_enabled"] is True
    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/auth/me").status_code == 401

    response = client.post(
        "/api/auth/login",
        json={"username": "ADMIN", "password": ADMIN_PASSWORD},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["token_type"] == "bearer"
    assert payload["user"]["role"] == "admin"
    token = payload["access_token"]

    me = client.get("/api/auth/me", headers=auth_headers(token))
    assert me.status_code == 200
    assert me.json()["authenticated"] is True
    assert me.json()["user"]["username"] == "admin"
    assert me.json()["is_admin"] is True

    # Only the token hash is stored.
    with sqlite3.connect(tmp_path / "auth-test.db") as conn:
        stored = conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
    assert stored != token
    assert len(stored) == 64

    assert client.post(
        "/api/auth/logout", headers=auth_headers(token)
    ).status_code == 200
    assert client.get(
        "/api/auth/me", headers=auth_headers(token)
    ).status_code == 401


def test_login_errors_are_generic_for_unknown_wrong_and_inactive(
    tmp_path, monkeypatch
):
    client = bootstrapped_client(tmp_path, monkeypatch)
    admin_token = login(client, "admin", ADMIN_PASSWORD)
    viewer = create_user(
        client, admin_token, "viewer1", VIEWER_PASSWORD, "viewer"
    )
    client.patch(
        f"/api/users/{viewer['id']}",
        headers=auth_headers(admin_token),
        json={"is_active": False},
    )

    messages = []
    for username, password in [
        ("missing", VIEWER_PASSWORD),
        ("admin", "WrongPassword123!"),
        ("viewer1", VIEWER_PASSWORD),
    ]:
        response = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        assert response.status_code == 401
        messages.append(response.json()["detail"])
    assert messages == ["Invalid username or password"] * 3


def test_role_enforcement_viewer_analyst_admin(tmp_path, monkeypatch):
    client = bootstrapped_client(tmp_path, monkeypatch)
    admin_token = login(client, "admin", ADMIN_PASSWORD)
    create_user(client, admin_token, "analyst1", ANALYST_PASSWORD, "analyst")
    create_user(client, admin_token, "viewer1", VIEWER_PASSWORD, "viewer")
    analyst_token = login(client, "analyst1", ANALYST_PASSWORD)
    viewer_token = login(client, "viewer1", VIEWER_PASSWORD)

    # Viewer: reads and exports work, mutations do not.
    assert client.get(
        "/api/cases", headers=auth_headers(viewer_token)
    ).status_code == 200
    assert client.get(
        "/api/export?format=csv", headers=auth_headers(viewer_token)
    ).status_code == 200
    assert client.get(
        "/api/report", headers=auth_headers(viewer_token)
    ).status_code == 200
    assert client.post(
        "/api/cases",
        headers=auth_headers(viewer_token),
        json={"name": "Viewer case"},
    ).status_code == 403
    assert client.post(
        "/api/sample-data", headers=auth_headers(viewer_token)
    ).status_code == 403
    assert client.get(
        "/api/users", headers=auth_headers(viewer_token)
    ).status_code == 403

    # Analyst: workflow mutations work, user management does not.
    created = client.post(
        "/api/cases",
        headers=auth_headers(analyst_token),
        json={"name": "Analyst case"},
    )
    assert created.status_code == 201
    assert client.get(
        "/api/users", headers=auth_headers(analyst_token)
    ).status_code == 403
    assert client.post(
        "/api/users",
        headers=auth_headers(analyst_token),
        json={
            "username": "another",
            "password": VIEWER_PASSWORD,
            "role": "viewer",
        },
    ).status_code == 403

    # Admin: full access.
    users = client.get("/api/users", headers=auth_headers(admin_token))
    assert users.status_code == 200
    assert [u["username"] for u in users.json()["items"]] == [
        "admin",
        "analyst1",
        "viewer1",
    ]


def test_demo_anonymous_is_read_only_and_login_unlocks_mutations(
    tmp_path, monkeypatch
):
    client = bootstrapped_client(tmp_path, monkeypatch, DEMO_MODE="true")
    health = client.get("/health").json()
    assert health["demo_mode"] is True
    assert health["auth_enabled"] is True
    assert health["access_mode"] == "demo"

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["anonymous"] is True
    assert me.json()["role"] == "viewer"
    assert me.json()["can_mutate"] is False

    cases = client.get("/api/cases")
    assert cases.status_code == 200
    sample = next(c for c in cases.json()["items"] if c["artifact_count"] == 40)
    assert client.get(f"/api/stats?case_id={sample['id']}").json()["total"] == 40
    assert client.get("/api/export?format=json").status_code == 200

    mutation = client.post("/api/cases", json={"name": "Anonymous case"})
    assert mutation.status_code == 403
    assert "Demo is read-only" in mutation.json()["detail"]
    assert client.post("/api/sample-data").status_code == 403
    assert client.delete("/api/iocs/1").status_code == 403

    admin_token = login(client, "admin", ADMIN_PASSWORD)
    assert client.post(
        "/api/cases",
        headers=auth_headers(admin_token),
        json={"name": "Admin demo case"},
    ).status_code == 201


def test_demo_without_admin_is_still_read_only(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch, DEMO_MODE="true")
    assert client.get("/health").json()["auth_enabled"] is False
    assert client.get("/api/cases").status_code == 200
    assert client.post("/api/cases", json={"name": "Nope"}).status_code == 403


def test_session_expiry_is_rejected(tmp_path, monkeypatch):
    client = bootstrapped_client(tmp_path, monkeypatch)
    token = login(client, "admin", ADMIN_PASSWORD)
    with sqlite3.connect(tmp_path / "auth-test.db") as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = '2000-01-01T00:00:00+00:00'"
        )
        conn.commit()
    assert client.get(
        "/api/auth/me", headers=auth_headers(token)
    ).status_code == 401


def test_change_password_revokes_other_sessions(tmp_path, monkeypatch):
    client = bootstrapped_client(tmp_path, monkeypatch)
    current_token = login(client, "admin", ADMIN_PASSWORD)
    other_token = login(client, "admin", ADMIN_PASSWORD)
    new_password = "NewAdminPassword456!"

    wrong = client.post(
        "/api/auth/change-password",
        headers=auth_headers(current_token),
        json={
            "current_password": "WrongPassword123!",
            "new_password": new_password,
        },
    )
    assert wrong.status_code == 401

    changed = client.post(
        "/api/auth/change-password",
        headers=auth_headers(current_token),
        json={
            "current_password": ADMIN_PASSWORD,
            "new_password": new_password,
        },
    )
    assert changed.status_code == 200
    assert client.get(
        "/api/auth/me", headers=auth_headers(current_token)
    ).status_code == 200
    assert client.get(
        "/api/auth/me", headers=auth_headers(other_token)
    ).status_code == 401
    assert client.post(
        "/api/auth/login",
        json={"username": "admin", "password": ADMIN_PASSWORD},
    ).status_code == 401
    assert login(client, "admin", new_password)


def test_user_management_validation_reset_and_delete_protections(
    tmp_path, monkeypatch
):
    client = bootstrapped_client(tmp_path, monkeypatch)
    admin_token = login(client, "admin", ADMIN_PASSWORD)
    admin_id = client.get(
        "/api/auth/me", headers=auth_headers(admin_token)
    ).json()["user"]["id"]

    short = client.post(
        "/api/users",
        headers=auth_headers(admin_token),
        json={"username": "shorty", "password": "short", "role": "viewer"},
    )
    assert short.status_code == 422
    assert "at least 12" in short.json()["detail"]

    viewer = create_user(
        client, admin_token, "viewer1", VIEWER_PASSWORD, "viewer"
    )
    duplicate = client.post(
        "/api/users",
        headers=auth_headers(admin_token),
        json={
            "username": "VIEWER1",
            "password": VIEWER_PASSWORD,
            "role": "viewer",
        },
    )
    assert duplicate.status_code == 409

    viewer_token = login(client, "viewer1", VIEWER_PASSWORD)
    reset_password = "ResetViewerPassword789!"
    reset = client.patch(
        f"/api/users/{viewer['id']}",
        headers=auth_headers(admin_token),
        json={"password": reset_password, "role": "analyst"},
    )
    assert reset.status_code == 200
    assert reset.json()["role"] == "analyst"
    assert client.get(
        "/api/auth/me", headers=auth_headers(viewer_token)
    ).status_code == 401
    assert login(client, "viewer1", reset_password)

    assert client.delete(
        f"/api/users/{admin_id}", headers=auth_headers(admin_token)
    ).status_code == 409
    assert client.patch(
        f"/api/users/{admin_id}",
        headers=auth_headers(admin_token),
        json={"role": "viewer"},
    ).status_code == 409
    assert client.delete(
        f"/api/users/{viewer['id']}", headers=auth_headers(admin_token)
    ).status_code == 200


def test_login_throttling_locks_after_repeated_failures(tmp_path, monkeypatch):
    client = bootstrapped_client(tmp_path, monkeypatch)
    client.app.state.auth.max_login_failures = 3
    for _ in range(3):
        response = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "WrongPassword123!"},
        )
        assert response.status_code == 401
    locked = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": ADMIN_PASSWORD},
    )
    assert locked.status_code == 429
    assert "Too many failed login attempts" in locked.json()["detail"]


def test_auth_tables_migrate_into_existing_database(tmp_path):
    db_path = tmp_path / "existing.db"
    store = ArtifactStore(db_path)
    store.create_case("Existing case")
    store.close()

    reopened = ArtifactStore(db_path)
    try:
        tables = {
            row[0]
            for row in reopened._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"users", "sessions", "cases", "artifacts"} <= tables
        assert reopened.get_case(2)["name"] == "Existing case"
    finally:
        reopened.close()
