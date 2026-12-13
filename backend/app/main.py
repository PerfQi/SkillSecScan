from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db
from .adapters import all_adapters
from .auth import require_owner
from .models import CreateScanPasteRequest, CreateScanUrlRequest, JobDetail, JobSummary
from .orchestrator import run_job
from .safe_url import UnsafeUrlError
from .skill_fetch import materialize_from_paste, materialize_from_upload, materialize_from_url

UPLOAD_ROOT = Path(__file__).resolve().parents[1] / "data" / "workspaces"
FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"

# Simple per-owner rate limit: max 10 scan creates / minute
_RATE: dict[str, deque[float]] = defaultdict(deque)
_RATE_MAX = 10
_RATE_WINDOW = 60.0
_MAX_ACTIVE = 3


def _rate_check(owner_id: str) -> None:
    now = time.monotonic()
    q = _RATE[owner_id]
    while q and now - q[0] > _RATE_WINDOW:
        q.popleft()
    if len(q) >= _RATE_MAX:
        raise HTTPException(status_code=429, detail="rate limit exceeded")
    if db.count_active_jobs(owner_id) >= _MAX_ACTIVE:
        raise HTTPException(status_code=429, detail="too many active scans")
    q.append(now)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(
    title="SkillSecScan",
    description="VirusTotal-style Skill security audit aggregator",
    version="0.1.0",
    lifespan=lifespan,
)

# Same-origin SPA; do not reflect credentials with wildcard origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "x-cursor-identity", "x-cursor-identity-v2"],
)


def _job_summary(row: dict) -> JobSummary:
    return JobSummary(
        id=row["id"],
        status=row["status"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        target=row["target"],
        engines_total=row["engines_total"],
        engines_done=row["engines_done"],
        verdict=row.get("verdict"),
        risk_score=row.get("risk_score"),
    )


def _job_detail(row: dict) -> JobDetail:
    return JobDetail(
        **_job_summary(row).model_dump(),
        engines=row.get("engines") or [],
    )


def _assert_owner(row: dict, owner_id: str) -> None:
    if row.get("owner_id") and row["owner_id"] != owner_id:
        raise HTTPException(status_code=404, detail="scan not found")


@app.get("/api/health")
async def health():
    return {"ok": True, "service": "SkillSecScan", "engines": len(all_adapters())}


@app.get("/api/engines")
async def engines():
    return [
        {
            "id": a.engine_id,
            "name": a.engine_name,
            "category": a.category,
            "homepage": a.homepage,
        }
        for a in all_adapters()
    ]


@app.post("/api/scans/url", response_model=JobSummary)
async def scan_url(body: CreateScanUrlRequest, background: BackgroundTasks, request: Request):
    owner_id = await require_owner(request)
    _rate_check(owner_id)
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    try:
        meta = await materialize_from_url(body.url.strip(), workspace)
    except UnsafeUrlError as exc:
        raise HTTPException(status_code=400, detail=f"不安全的 URL：{exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"无法获取 skill：{exc}") from exc
    adapters = all_adapters()
    target = {
        "kind": "url",
        "url": body.url.strip(),
        "filename": None,
        "display": body.url.strip(),
        "skill_name": meta.get("skill_name"),
        "owner_repo": meta.get("owner_repo"),
    }
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters), owner_id=owner_id)
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.post("/api/scans/paste", response_model=JobSummary)
async def scan_paste(body: CreateScanPasteRequest, background: BackgroundTasks, request: Request):
    owner_id = await require_owner(request)
    _rate_check(owner_id)
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    try:
        meta = materialize_from_paste(body.content, workspace, body.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    adapters = all_adapters()
    target = {
        "kind": "paste",
        "url": None,
        "filename": meta.get("display"),
        "display": meta.get("display") or "SKILL.md",
        "skill_name": meta.get("skill_name"),
        "owner_repo": None,
    }
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters), owner_id=owner_id)
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.post("/api/scans/upload", response_model=JobSummary)
async def scan_upload(
    background: BackgroundTasks,
    request: Request,
    file: UploadFile = File(...),
):
    owner_id = await require_owner(request)
    _rate_check(owner_id)
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    data = await file.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="文件过大（上限 5MB）")
    try:
        meta = materialize_from_upload(data, file.filename or "upload.bin", workspace)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    adapters = all_adapters()
    target = {
        "kind": "upload",
        "url": None,
        "filename": meta.get("display"),
        "display": meta.get("display") or "upload",
        "skill_name": meta.get("skill_name"),
        "owner_repo": None,
    }
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters), owner_id=owner_id)
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.get("/api/scans", response_model=list[JobSummary])
async def list_scans(request: Request, limit: int = 20):
    owner_id = await require_owner(request)
    return [
        _job_summary(r)
        for r in db.list_jobs(limit=min(max(limit, 1), 50), owner_id=owner_id)
    ]


@app.get("/api/scans/{job_id}", response_model=JobDetail)
async def get_scan(job_id: str, request: Request):
    owner_id = await require_owner(request)
    if not job_id.isalnum() or len(job_id) > 32:
        raise HTTPException(status_code=404, detail="scan not found")
    row = db.get_job(job_id)
    if not row:
        raise HTTPException(status_code=404, detail="scan not found")
    _assert_owner(row, owner_id)
    return _job_detail(row)


# Serve built frontend when present
if FRONTEND_DIST.exists():
    assets = FRONTEND_DIST / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/")
    async def index():
        return FileResponse(FRONTEND_DIST / "index.html")

    @app.get("/{full_path:path}")
    async def spa_fallback(full_path: str):
        if full_path.startswith("api/") or ".." in full_path.split("/"):
            raise HTTPException(status_code=404)
        dist_root = FRONTEND_DIST.resolve()
        candidate = (FRONTEND_DIST / full_path).resolve()
        try:
            candidate.relative_to(dist_root)
        except ValueError:
            return FileResponse(FRONTEND_DIST / "index.html")
        if candidate.is_file() and candidate.exists():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")
