from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"


class EngineStatus(str, Enum):
    pending = "pending"
    running = "running"
    clean = "clean"
    suspicious = "suspicious"
    malicious = "malicious"
    degraded = "degraded"
    not_installed = "not_installed"
    error = "error"
    link_out = "link_out"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    unknown = "unknown"


class Finding(BaseModel):
    title: str
    severity: Severity = Severity.unknown
    description: str | None = None
    evidence: str | None = None
    location: str | None = None
    category: str | None = None


class EngineResult(BaseModel):
    engine_id: str
    engine_name: str
    category: str  # online | local | link_out
    status: EngineStatus
    summary: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    raw: dict[str, Any] | None = None
    external_url: str | None = None
    error: str | None = None
    degraded_reason: str | None = None
    duration_ms: int | None = None


class ScanTarget(BaseModel):
    kind: str  # url | upload | paste
    url: str | None = None
    filename: str | None = None
    display: str
    skill_name: str | None = None
    owner_repo: str | None = None


class CreateScanUrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2000)


class CreateScanPasteRequest(BaseModel):
    content: str = Field(min_length=1, max_length=500_000)
    filename: str = Field(default="SKILL.md", max_length=200)


class JobSummary(BaseModel):
    id: str
    status: JobStatus
    created_at: str
    updated_at: str
    target: ScanTarget
    engines_total: int
    engines_done: int
    verdict: str | None = None
    risk_score: float | None = None


class JobDetail(JobSummary):
    engines: list[EngineResult] = Field(default_factory=list)
