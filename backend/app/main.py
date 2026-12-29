"""FastAPI application — REST API for the dashboard.

Run from backend/:
    uvicorn app.main:app --reload --port 8000

Phase 5: every artifact query is scoped to a case (``case_id`` query
parameter; omitted means the Default case). Cases and IOCs have their
own CRUD endpoints; artifacts support analyst notes + bookmarks via
PATCH.

Deployment (see DEPLOY.md) is env-driven; local behaviour is the
default when nothing is set:

- ``DEMO_MODE=true`` — on startup, auto-load the sample scenario if
  the DB has no sample case yet (public demo is never empty).
- ``CORS_ORIGINS`` — comma-separated extra allowed origins (the
  deployed frontend URL). Localhost origins are always allowed.
- ``MAX_UPLOAD_MB`` — ingest upload size cap (default 25).
- ``EAID_DB_PATH`` — SQLite database path override.
- ``PORT`` — read by the container start command, not the app:
  ``uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}``
"""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel

from .db import SAMPLE_CASE_NAME, ArtifactStore, CaseError
from .export import records_to_csv, records_to_json
from .ingest import ingest_file
from .iocs import IocError, parse_ioc_import
from .report import build_pdf_report
from .sample import load_sample_data

DEFAULT_DB = Path(__file__).resolve().parent.parent / "data" / "artifacts.db"

LOCALHOST_ORIGIN_REGEX = r"http://(localhost|127\.0\.0\.1)(:\d+)?"
DEFAULT_MAX_UPLOAD_MB = 25


def env_flag(name: str) -> bool:
    """True when env var *name* is set to a truthy value."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def parse_cors_origins(value: str | None) -> list[str]:
    """Parse the comma-separated CORS_ORIGINS env var into origins."""
    if not value:
        return []
    return [origin.strip().rstrip("/") for origin in value.split(",")
            if origin.strip()]


def max_upload_bytes() -> int:
    """Ingest upload cap from MAX_UPLOAD_MB (default 25 MB)."""
    raw = os.environ.get("MAX_UPLOAD_MB", "").strip()
    try:
        megabytes = float(raw) if raw else DEFAULT_MAX_UPLOAD_MB
    except ValueError:
        megabytes = DEFAULT_MAX_UPLOAD_MB
    if megabytes <= 0:
        megabytes = DEFAULT_MAX_UPLOAD_MB
    return int(megabytes * 1024 * 1024)


class CaseCreate(BaseModel):
    name: str
    description: str = ""


class CaseUpdate(BaseModel):
    name: str | None = None
    description: str | None = None


class ArtifactUpdate(BaseModel):
    note: str | None = None
    bookmarked: bool | None = None


class IocCreate(BaseModel):
    value: str
    type: str | None = None  # auto-detected when omitted
    label: str = ""
    case_id: int | None = None


class IocImport(BaseModel):
    content: str  # CSV, JSON, or one-per-line text
    case_id: int | None = None


def create_app(db_path: str | Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Endpoint Artifact Intelligence Dashboard",
        description="DFIR artifact collection, normalisation and timeline API",
        version="0.5.0",
    )
    # Localhost frontend development always works; deployed frontends
    # are added via CORS_ORIGINS (comma-separated, see DEPLOY.md).
    app.add_middleware(
        CORSMiddleware,
        allow_origins=parse_cors_origins(os.environ.get("CORS_ORIGINS")),
        allow_origin_regex=LOCALHOST_ORIGIN_REGEX,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    store = ArtifactStore(
        db_path or os.environ.get("EAID_DB_PATH", str(DEFAULT_DB))
    )
    app.state.store = store

    if env_flag("DEMO_MODE"):
        # Public demo: never serve an empty dashboard. Seed the sample
        # scenario once; restarts against the same DB are a no-op
        # (and load_sample_data itself dedupes, so this is safe even
        # if the case exists but is somehow empty of IOCs).
        has_sample_case = any(
            case["name"] == SAMPLE_CASE_NAME for case in store.list_cases()
        )
        if not has_sample_case:
            load_sample_data(store)

    def resolve_case(case_id: int | None) -> int:
        try:
            return store.resolve_case_id(case_id)
        except CaseError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "service": "endpoint-artifact-intelligence-dashboard",
            "demo_mode": env_flag("DEMO_MODE"),
        }

    # -- cases ------------------------------------------------------------

    @app.get("/api/cases")
    def list_cases() -> dict:
        return {"items": store.list_cases(), "default_case_id": store.default_case_id}

    @app.post("/api/cases", status_code=201)
    def create_case(payload: CaseCreate) -> dict:
        try:
            return store.create_case(payload.name, payload.description)
        except CaseError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/cases/{case_id}")
    def get_case(case_id: int) -> dict:
        case = store.get_case(case_id)
        if case is None:
            raise HTTPException(status_code=404, detail=f"Case {case_id} does not exist")
        return case

    @app.patch("/api/cases/{case_id}")
    def update_case(case_id: int, payload: CaseUpdate) -> dict:
        try:
            return store.update_case(case_id, payload.name, payload.description)
        except CaseError as exc:
            status = 404 if "does not exist" in str(exc) else 409
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    @app.delete("/api/cases/{case_id}")
    def delete_case(case_id: int) -> dict:
        try:
            return store.delete_case(case_id)
        except CaseError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # -- artifacts ----------------------------------------------------------

    @app.get("/api/stats")
    def stats(case_id: int | None = Query(default=None)) -> dict:
        return store.stats(case_id=resolve_case(case_id))

    @app.get("/api/artifacts")
    def list_artifacts(
        type: str | None = Query(
            default=None,
            description="prefetch|lnk|evtx|browser|jumplist|registry|"
            "recyclebin|shimcache|amcache|shellbags|mft|win_timeline",
        ),
        search: str | None = Query(default=None),
        flagged: bool = Query(default=False),
        bookmarked: bool = Query(default=False),
        case_id: int | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict:
        records, total = store.list_artifacts(
            source_type=type,
            search=search,
            flagged_only=flagged,
            bookmarked_only=bookmarked,
            limit=limit,
            offset=offset,
            case_id=resolve_case(case_id),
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

    @app.patch("/api/artifacts/{artifact_id}")
    def update_artifact(artifact_id: int, payload: ArtifactUpdate) -> dict:
        record = store.update_artifact(
            artifact_id, note=payload.note, bookmarked=payload.bookmarked
        )
        if record is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        return record.to_dict()

    @app.get("/api/timeline")
    def timeline(
        type: str | None = Query(default=None),
        start: str | None = Query(default=None, description="ISO-8601 lower bound"),
        end: str | None = Query(default=None, description="ISO-8601 upper bound"),
        case_id: int | None = Query(default=None),
        limit: int = Query(default=500, ge=1, le=5000),
    ) -> dict:
        records = store.timeline(
            source_type=type,
            start=start,
            end=end,
            limit=limit,
            case_id=resolve_case(case_id),
        )
        return {
            "total": len(records),
            "items": [record.to_dict() for record in records],
        }

    @app.get("/api/export")
    def export_artifacts(
        format: str = Query(default="csv", description="csv|json"),
        type: str | None = Query(default=None),
        search: str | None = Query(default=None),
        flagged: bool = Query(default=False),
        bookmarked: bool = Query(default=False),
        case_id: int | None = Query(default=None),
    ) -> Response:
        records = store.export_artifacts(
            source_type=type,
            search=search,
            flagged_only=flagged,
            bookmarked_only=bookmarked,
            case_id=resolve_case(case_id),
        )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        if format == "csv":
            return Response(
                content=records_to_csv(records),
                media_type="text/csv",
                headers={
                    "Content-Disposition": (
                        f'attachment; filename="artifacts-{stamp}.csv"'
                    )
                },
            )
        if format == "json":
            return Response(
                content=records_to_json(records),
                media_type="application/json",
                headers={
                    "Content-Disposition": (
                        f'attachment; filename="artifacts-{stamp}.json"'
                    )
                },
            )
        raise HTTPException(
            status_code=422, detail="format must be 'csv' or 'json'"
        )

    @app.get("/api/report")
    def pdf_report(case_id: int | None = Query(default=None)) -> Response:
        resolved = resolve_case(case_id)
        case = store.get_case(resolved)
        records = store.export_artifacts(case_id=resolved)
        try:
            pdf = build_pdf_report(
                records,
                case_name=case["name"] if case else None,
                iocs=store.list_iocs(resolved),
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=501, detail=str(exc)) from exc
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="artifact-report-{stamp}.pdf"'
                )
            },
        )

    # -- IOCs -----------------------------------------------------------------

    @app.get("/api/iocs")
    def list_iocs(case_id: int | None = Query(default=None)) -> dict:
        resolved = resolve_case(case_id)
        return {"case_id": resolved, "items": store.list_iocs(resolved)}

    @app.post("/api/iocs", status_code=201)
    def create_ioc(payload: IocCreate) -> dict:
        resolved = resolve_case(payload.case_id)
        try:
            ioc, created = store.add_ioc(
                payload.value,
                ioc_type=payload.type,
                label=payload.label,
                case_id=resolved,
            )
        except IocError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {**ioc, "created": created}

    @app.post("/api/iocs/import")
    def import_iocs(payload: IocImport) -> dict:
        resolved = resolve_case(payload.case_id)
        try:
            entries = parse_ioc_import(payload.content)
        except IocError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return store.import_iocs(entries, case_id=resolved)

    @app.delete("/api/iocs/{ioc_id}")
    def delete_ioc(ioc_id: int) -> dict:
        if not store.delete_ioc(ioc_id):
            raise HTTPException(status_code=404, detail="IOC not found")
        return {"deleted_ioc_id": ioc_id}

    # -- ingest / sample --------------------------------------------------------

    @app.post("/api/ingest")
    async def ingest_upload(
        file: UploadFile = File(...),
        case_id: int | None = Form(default=None),
    ) -> dict:
        resolved = resolve_case(case_id)
        suffix = Path(file.filename or "upload").suffix
        cap = max_upload_bytes()
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp_path = Path(tmp.name)
            written = 0
            while chunk := await file.read(1024 * 1024):
                written += len(chunk)
                if written > cap:
                    tmp_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=413,
                        detail=(
                            f"Upload too large: limit is "
                            f"{cap // (1024 * 1024)} MB "
                            f"(MAX_UPLOAD_MB)"
                        ),
                    )
                tmp.write(chunk)
        try:
            # Keep the original filename visible in stored records.
            named_path = tmp_path.with_name(file.filename or tmp_path.name)
            if named_path != tmp_path:
                tmp_path.rename(named_path)
                tmp_path = named_path
            result = ingest_file(store, tmp_path, case_id=resolved)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        finally:
            tmp_path.unlink(missing_ok=True)
        result["file"] = file.filename
        return result

    @app.post("/api/sample-data")
    def sample_data() -> dict:
        result = load_sample_data(store)
        return {**result, "stats": store.stats(case_id=result["case"]["id"])}

    return app


app = create_app()
