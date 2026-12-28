"""FastAPI application — Phase 1 REST API for the dashboard.

Run from backend/:
    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from .db import ArtifactStore
from .ingest import ingest_file
from .sample import load_sample_data

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "artifacts.db"


def create_app(db_path: str | Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Endpoint Artifact Intelligence Dashboard",
        description="DFIR artifact collection, normalisation and timeline API",
        version="0.1.0",
    )
    # Localhost frontend development (Phase 2 Next.js dashboard).
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
        allow_methods=["*"],
        allow_headers=["*"],
    )

    store = ArtifactStore(
        db_path or os.environ.get("EAID_DB_PATH", str(DEFAULT_DB))
    )
    app.state.store = store

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "endpoint-artifact-intelligence-dashboard"}

    @app.get("/api/stats")
    def stats() -> dict:
        return store.stats()

    @app.get("/api/artifacts")
    def list_artifacts(
        type: str | None = Query(default=None, description="prefetch|lnk|evtx|browser"),
        search: str | None = Query(default=None),
        flagged: bool = Query(default=False),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict:
        records, total = store.list_artifacts(
            source_type=type,
            search=search,
            flagged_only=flagged,
            limit=limit,
            offset=offset,
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [record.to_dict() for record in records],
        }

    @app.get("/api/artifacts/{artifact_id}")
    def get_artifact(artifact_id: int) -> dict:
        record = store.get_artifact(artifact_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        return record.to_dict()

    @app.get("/api/timeline")
    def timeline(
        type: str | None = Query(default=None),
        start: str | None = Query(default=None, description="ISO-8601 lower bound"),
        end: str | None = Query(default=None, description="ISO-8601 upper bound"),
        limit: int = Query(default=500, ge=1, le=5000),
    ) -> dict:
        records = store.timeline(
            source_type=type, start=start, end=end, limit=limit
        )
        return {
            "total": len(records),
            "items": [record.to_dict() for record in records],
        }

    @app.post("/api/ingest")
    async def ingest_upload(file: UploadFile = File(...)) -> dict:
        suffix = Path(file.filename or "upload").suffix
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(await file.read())
            tmp_path = Path(tmp.name)
        try:
            # Keep the original filename visible in stored records.
            named_path = tmp_path.with_name(file.filename or tmp_path.name)
            if named_path != tmp_path:
                tmp_path.rename(named_path)
                tmp_path = named_path
            result = ingest_file(store, tmp_path)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        finally:
            tmp_path.unlink(missing_ok=True)
        result["file"] = file.filename
        return result

    @app.post("/api/sample-data")
    def sample_data() -> dict:
        result = load_sample_data(store)
        return {**result, "stats": store.stats()}

    return app


app = create_app()
