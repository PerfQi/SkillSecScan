from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db
from .adapters import all_adapters
from .models import CreateScanPasteRequest, CreateScanUrlRequest, JobDetail, JobSummary
from .orchestrator import run_job
from .skill_fetch import materialize_from_paste, materialize_from_upload, materialize_from_url

UPLOAD_ROOT = Path(__file__).resolve().parents[1] / "data" / "workspaces"
FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"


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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
async def scan_url(body: CreateScanUrlRequest, background: BackgroundTasks):
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    try:
        meta = await materialize_from_url(body.url.strip(), workspace)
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
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters))
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.post("/api/scans/paste", response_model=JobSummary)
async def scan_paste(body: CreateScanPasteRequest, background: BackgroundTasks):
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    meta = materialize_from_paste(body.content, workspace, body.filename)
    adapters = all_adapters()
    target = {
        "kind": "paste",
        "url": None,
        "filename": body.filename,
        "display": body.filename,
        "skill_name": meta.get("skill_name"),
        "owner_repo": None,
    }
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters))
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.post("/api/scans/upload", response_model=JobSummary)
async def scan_upload(background: BackgroundTasks, file: UploadFile = File(...)):
    job_id = uuid.uuid4().hex[:12]
    workspace = UPLOAD_ROOT / job_id
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="文件过大（上限 20MB）")
    meta = materialize_from_upload(data, file.filename or "upload.bin", workspace)
    adapters = all_adapters()
    target = {
        "kind": "upload",
        "url": None,
        "filename": file.filename,
        "display": file.filename or "upload",
        "skill_name": meta.get("skill_name"),
        "owner_repo": None,
    }
    db.create_job(job_id, target, str(workspace), engines_total=len(adapters))
    meta = {**meta, "workspace": str(workspace)}
    background.add_task(run_job, job_id, meta)
    row = db.get_job(job_id)
    assert row
    return _job_summary(row)


@app.get("/api/scans", response_model=list[JobSummary])
async def list_scans(limit: int = 20):
    return [_job_summary(r) for r in db.list_jobs(limit=min(limit, 100))]


@app.get("/api/scans/{job_id}", response_model=JobDetail)
async def get_scan(job_id: str):
    row = db.get_job(job_id)
    if not row:
        raise HTTPException(status_code=404, detail="scan not found")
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
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404)
        candidate = FRONTEND_DIST / full_path
        if candidate.exists() and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")
