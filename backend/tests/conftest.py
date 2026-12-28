"""Shared fixtures: temp store, sample evidence, API client."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.db import ArtifactStore  # noqa: E402
from app.main import create_app  # noqa: E402
from app.sample import generate_sample_data  # noqa: E402


@pytest.fixture()
def store(tmp_path):
    artifact_store = ArtifactStore(tmp_path / "test.db")
    yield artifact_store
    artifact_store.close()


@pytest.fixture()
def sample_dir(tmp_path):
    """Freshly generated sample evidence set in a temp directory."""
    return generate_sample_data(tmp_path / "sample_data", force=True)


@pytest.fixture()
def client(tmp_path):
    from fastapi.testclient import TestClient

    app = create_app(db_path=tmp_path / "api-test.db")
    with TestClient(app) as test_client:
        yield test_client
