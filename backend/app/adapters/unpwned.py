from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from pathlib import Path

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


class UnpwnedAdapter(ScannerAdapter):
    engine_id = "unpwned"
    engine_name = "UNPWNED"
    category = "online"
    homepage = "https://www.unpwned.io/skill-scanner"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        api_key = os.environ.get("UNPWNED_API_KEY", "").strip()
        if not api_key:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="需要 UNPWNED_API_KEY（网站 Settings → API keys）；无密钥时无法绕过 Cloudflare",
                degraded_reason="api_key_required",
                external_url=self.homepage,
            )

        npx = shutil.which("npx")
        if not npx:
            return self._timed_result(
                status=EngineStatus.not_installed,
                started=started,
                summary="npx 不可用，无法运行 @unpwned/skill-scan",
                degraded_reason="npx_missing",
            )

        target = ctx.github_skill_url or ctx.source_url
        if not target and ctx.workspace.exists():
            target = str(ctx.workspace)
        if not target:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="需要 GitHub URL 或本地 skill 目录",
                degraded_reason="no_input",
            )

        cmd = [npx, "-y", "@unpwned/skill-scan", "--json", "--key", api_key, target]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**os.environ, "UNPWNED_API_KEY": api_key},
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="UNPWNED CLI 执行失败",
                error=str(exc),
                degraded_reason="exec_failed",
            )

        text = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace")
        if not text:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="UNPWNED 无输出",
                error=err[:500],
                degraded_reason="cli_error",
            )
        try:
            idx = text.find("{")
            data = json.loads(text[idx:]) if idx >= 0 else None
        except json.JSONDecodeError:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="无法解析 UNPWNED JSON",
                error=text[:500],
                degraded_reason="parse_error",
            )

        if not isinstance(data, dict):
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="UNPWNED 返回异常",
                degraded_reason="parse_error",
            )

        verdict = str(data.get("verdict") or data.get("outcome") or data.get("decision") or "").lower()
        status = self.map_risk_status(verdict)
        findings = []
        for item in data.get("findings") or data.get("indicators") or []:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "medium").lower()
            try:
                severity = Severity(sev)
            except ValueError:
                severity = Severity.medium
            findings.append(
                Finding(
                    title=item.get("title") or item.get("rule") or "Indicator",
                    severity=severity,
                    description=item.get("description") or item.get("message"),
                    evidence=item.get("evidence") or item.get("snippet"),
                    location=item.get("location") or item.get("path"),
                )
            )
        return self._timed_result(
            status=status if verdict else (EngineStatus.suspicious if findings else EngineStatus.clean),
            started=started,
            summary=verdict or f"findings={len(findings)}",
            findings=findings,
            raw=data,
        )
