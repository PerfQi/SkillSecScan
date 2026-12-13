from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..models import EngineResult, EngineStatus, Finding


@dataclass
class ScanContext:
    job_id: str
    workspace: Path
    skill_md: Path | None
    skill_text: str | None
    source_url: str | None
    display: str
    skill_name: str | None
    owner_repo: str | None  # e.g. vercel-labs/skills
    github_skill_url: str | None


class ScannerAdapter(ABC):
    engine_id: str
    engine_name: str
    category: str  # online | local | link_out
    homepage: str

    @abstractmethod
    async def scan(self, ctx: ScanContext) -> EngineResult:
        raise NotImplementedError

    def pending(self) -> EngineResult:
        return EngineResult(
            engine_id=self.engine_id,
            engine_name=self.engine_name,
            category=self.category,
            status=EngineStatus.pending,
            external_url=self.homepage,
        )

    def _timed_result(
        self,
        *,
        status: EngineStatus,
        started: float,
        summary: str | None = None,
        risk_score: float | None = None,
        risk_level: str | None = None,
        findings: list[Finding] | None = None,
        raw: dict[str, Any] | None = None,
        error: str | None = None,
        degraded_reason: str | None = None,
        external_url: str | None = None,
    ) -> EngineResult:
        return EngineResult(
            engine_id=self.engine_id,
            engine_name=self.engine_name,
            category=self.category,
            status=status,
            summary=summary,
            risk_score=risk_score,
            risk_level=risk_level,
            findings=findings or [],
            raw=raw,
            external_url=external_url or self.homepage,
            error=error,
            degraded_reason=degraded_reason,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    @staticmethod
    def map_risk_status(level: str | None, score: float | None = None) -> EngineStatus:
        if level is None and score is None:
            return EngineStatus.suspicious
        text = (level or "").lower()
        if text in {"clean", "safe", "allow", "pass", "ok", "none"}:
            return EngineStatus.clean
        if text in {"critical", "malicious", "deny", "block", "unsafe"}:
            return EngineStatus.malicious
        if text in {"high", "suspicious", "warn", "warning", "review", "moderate", "medium"}:
            return EngineStatus.suspicious
        if text in {"low", "info"}:
            if score is not None and score >= 70:
                return EngineStatus.suspicious
            return EngineStatus.clean
        if score is not None:
            if score >= 80:
                return EngineStatus.malicious
            if score >= 40:
                return EngineStatus.suspicious
            return EngineStatus.clean
        return EngineStatus.suspicious
