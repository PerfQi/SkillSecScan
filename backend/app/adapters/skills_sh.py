from __future__ import annotations

import re
import time
from urllib.parse import urlparse

import httpx

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


class SkillsShAdapter(ScannerAdapter):
    """Lookup existing audits on skills.sh (not a live scan of arbitrary content)."""

    engine_id = "skills_sh"
    engine_name = "skills.sh Audits"
    category = "online"
    homepage = "https://skills.sh/audits"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        source, skill = self._resolve(ctx)
        if not source or not skill:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="无法从输入解析 owner/repo + skill（仅支持已收录审计查询）",
                degraded_reason="lookup_only_needs_github_skill",
                external_url=self.homepage,
            )

        try:
            async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
                resp = await client.get(
                    "https://skills.sh/api/audit",
                    params={"source": source, "skills": skill},
                )
                if resp.status_code >= 400:
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary=f"HTTP {resp.status_code}",
                        error=resp.text[:500],
                        degraded_reason="http_error",
                        external_url=f"https://skills.sh/{source}/{skill}",
                    )
                data = resp.json()
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="查询失败",
                error=str(exc),
                degraded_reason="request_failed",
            )

        skill_data = data.get(skill) if isinstance(data, dict) else None
        if not skill_data:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary=f"skills.sh 暂无 {source}/{skill} 的审计记录",
                degraded_reason="not_in_catalog",
                raw=data if isinstance(data, dict) else None,
                external_url=f"https://skills.sh/{source}/{skill}",
            )

        findings: list[Finding] = []
        worst = EngineStatus.clean
        for engine, payload in skill_data.items():
            if not isinstance(payload, dict):
                continue
            risk = str(payload.get("risk") or "unknown")
            status = self.map_risk_status(risk)
            if status == EngineStatus.malicious:
                worst = EngineStatus.malicious
            elif status == EngineStatus.suspicious and worst == EngineStatus.clean:
                worst = EngineStatus.suspicious
            alerts = payload.get("alerts")
            findings.append(
                Finding(
                    title=f"{engine}: {risk}",
                    severity=Severity.medium if status == EngineStatus.suspicious else (
                        Severity.high if status == EngineStatus.malicious else Severity.low
                    ),
                    description=f"analyzedAt={payload.get('analyzedAt')} alerts={alerts} score={payload.get('score')}",
                    category=engine,
                )
            )

        return self._timed_result(
            status=worst,
            started=started,
            summary=f"catalog lookup {source}/{skill}",
            findings=findings,
            raw=skill_data,
            external_url=f"https://skills.sh/{source}/{skill}",
        )

    def _resolve(self, ctx: ScanContext) -> tuple[str | None, str | None]:
        if ctx.owner_repo and ctx.skill_name:
            return ctx.owner_repo, ctx.skill_name
        url = ctx.source_url or ctx.github_skill_url or ""
        if not url:
            return None, None
        # github.com/owner/repo/.../skills/name or /name/SKILL.md
        m = re.search(
            r"github\.com/([^/]+)/([^/]+)(?:/tree/[^/]+|/blob/[^/]+)?/(?:skills/)?([^/]+)(?:/SKILL\.md)?",
            url,
        )
        if m:
            owner, repo, skill = m.group(1), m.group(2), m.group(3)
            if skill.lower() == "skill.md":
                return None, None
            return f"{owner}/{repo}", skill
        # skills.sh/owner/repo/skill
        parsed = urlparse(url)
        if "skills.sh" in (parsed.netloc or ""):
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) >= 3:
                return f"{parts[0]}/{parts[1]}", parts[2]
        return None, None
