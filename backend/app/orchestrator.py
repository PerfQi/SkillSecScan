from __future__ import annotations

import asyncio
from pathlib import Path

from . import db
from .adapters import all_adapters
from .adapters.base import ScanContext
from .models import EngineStatus


def compute_verdict(engines: list[dict]) -> tuple[str, float | None]:
    statuses = [e.get("status") for e in engines]
    if EngineStatus.malicious.value in statuses:
        return "malicious", 90.0
    if EngineStatus.suspicious.value in statuses:
        return "suspicious", 55.0
    actionable = [
        s
        for s in statuses
        if s
        in {
            EngineStatus.clean.value,
            EngineStatus.suspicious.value,
            EngineStatus.malicious.value,
        }
    ]
    if actionable and all(s == EngineStatus.clean.value for s in actionable):
        return "clean", 5.0
    if any(s == EngineStatus.clean.value for s in statuses):
        return "partial", 20.0
    return "degraded", None


async def run_job(job_id: str, meta: dict) -> None:
    adapters = all_adapters()
    db.update_job(job_id, status="running")

    workspace = Path(meta["workspace"])
    ctx = ScanContext(
        job_id=job_id,
        workspace=workspace,
        skill_md=Path(meta["skill_md"]) if meta.get("skill_md") else None,
        skill_text=meta.get("skill_text"),
        source_url=meta.get("source_url"),
        display=meta.get("display") or job_id,
        skill_name=meta.get("skill_name"),
        owner_repo=meta.get("owner_repo"),
        github_skill_url=meta.get("github_skill_url"),
    )

    # Seed pending rows
    for adapter in adapters:
        db.upsert_engine_result(job_id, adapter.engine_id, adapter.pending().model_dump())

    done = 0
    results: list[dict] = []
    sem = asyncio.Semaphore(5)

    async def _run_one(adapter):
        nonlocal done
        async with sem:
            running = adapter.pending().model_dump()
            running["status"] = EngineStatus.running.value
            db.upsert_engine_result(job_id, adapter.engine_id, running)
            try:
                result = await adapter.scan(ctx)
            except Exception as exc:  # noqa: BLE001
                result = adapter._timed_result(  # noqa: SLF001
                    status=EngineStatus.error,
                    started=0.0,
                    summary="adapter crashed",
                    error=str(exc),
                    degraded_reason="exception",
                )
            payload = result.model_dump()
            db.upsert_engine_result(job_id, adapter.engine_id, payload)
            done += 1
            db.update_job(job_id, engines_done=done)
            results.append(payload)

    await asyncio.gather(*[_run_one(a) for a in adapters])
    # Reload authoritative results
    job = db.get_job(job_id) or {}
    engines = job.get("engines") or results
    verdict, score = compute_verdict(engines)
    db.update_job(job_id, status="completed", verdict=verdict, risk_score=score, engines_done=len(engines))
