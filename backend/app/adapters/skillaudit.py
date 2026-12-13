from __future__ import annotations

import time

import httpx

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


class SkillAuditAdapter(ScannerAdapter):
    engine_id = "skillaudit"
    engine_name = "SkillAudit"
    category = "online"
    homepage = "https://skillaudit.vercel.app/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                if ctx.source_url:
                    resp = await client.post(
                        "https://skillaudit.vercel.app/scan/url",
                        json={"url": ctx.source_url},
                    )
                elif ctx.skill_text:
                    resp = await client.post(
                        "https://skillaudit.vercel.app/scan/content",
                        json={"content": ctx.skill_text},
                    )
                else:
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary="需要 URL 或 SKILL.md 内容",
                        degraded_reason="no_input",
                    )
                if resp.status_code >= 400:
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary=f"HTTP {resp.status_code}",
                        error=resp.text[:500],
                        degraded_reason="http_error",
                    )
                data = resp.json()
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="请求失败",
                error=str(exc),
                degraded_reason="request_failed",
            )

        findings = []
        for item in data.get("findings") or []:
            sev = str(item.get("severity") or item.get("level") or "unknown").lower()
            try:
                severity = Severity(sev)
            except ValueError:
                severity = Severity.unknown
            findings.append(
                Finding(
                    title=item.get("title") or item.get("rule") or item.get("id") or "Finding",
                    severity=severity,
                    description=item.get("description") or item.get("message"),
                    evidence=item.get("evidence") or item.get("match"),
                    location=str(item.get("line") or item.get("location") or "") or None,
                    category=item.get("category"),
                )
            )

        risk_level = data.get("riskLevel") or data.get("risk_level")
        risk_score = data.get("riskScore")
        if isinstance(risk_score, (int, float)):
            risk_score = float(risk_score)
        else:
            risk_score = None
        status = self.map_risk_status(str(risk_level) if risk_level else None, risk_score)
        if status == EngineStatus.clean and not findings:
            status = EngineStatus.clean
        summary = (
            f"risk={risk_level or 'n/a'} score={risk_score if risk_score is not None else 'n/a'} "
            f"findings={len(findings)}"
        )
        report_id = data.get("id") or data.get("scanId")
        external = f"https://skillaudit.vercel.app/report/{report_id}" if report_id else self.homepage
        return self._timed_result(
            status=status,
            started=started,
            summary=summary,
            risk_score=risk_score,
            risk_level=str(risk_level) if risk_level else None,
            findings=findings,
            raw=data if isinstance(data, dict) else {"data": data},
            external_url=external,
        )
