from __future__ import annotations

import time

import httpx

from ..models import EngineStatus
from .base import ScanContext, ScannerAdapter


class SkillSecurityAdapter(ScannerAdapter):
    """SkillSecurity requires Cloudflare Turnstile; we probe API and degrade honestly."""

    engine_id = "skillsecurity"
    engine_name = "SkillSecurity"
    category = "online"
    homepage = "https://skillsecurity.net/zh"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        # Probe that the API exists; without Turnstile token it rejects input.
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(
                    "https://skillsecurity.net/api/v1/scan",
                    json={"content": (ctx.skill_text or "---\nname: probe\n---\n# probe")[:200]},
                )
                body = resp.text[:400]
                # validation_failed without turnstile is expected
                if resp.status_code in (400, 401, 403) or "validation_failed" in body or "turnstile" in body.lower():
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary="API 需要 Cloudflare Turnstile，无法在服务端代扫",
                        error=body,
                        degraded_reason="turnstile_required",
                        external_url=self.homepage,
                        raw={"http_status": resp.status_code},
                    )
                if resp.status_code >= 400:
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary=f"HTTP {resp.status_code}",
                        error=body,
                        degraded_reason="http_error",
                    )
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="无法连通 SkillSecurity API",
                error=str(exc),
                degraded_reason="request_failed",
            )

        return self._timed_result(
            status=EngineStatus.link_out,
            started=started,
            summary="请在 SkillSecurity 网站完成人机验证后扫描",
            degraded_reason="interactive_only",
            external_url=self.homepage,
        )
