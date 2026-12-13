from __future__ import annotations

import asyncio
import json
import shutil
import time
from pathlib import Path

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


class SkillTotalAdapter(ScannerAdapter):
    engine_id = "skilltotal"
    engine_name = "SkillTotal"
    category = "online"
    homepage = "https://www.skilltotal.ai/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        uvx = shutil.which("uvx")
        if not uvx:
            # try common install path
            candidate = Path.home() / ".local" / "bin" / "uvx"
            uvx = str(candidate) if candidate.exists() else None
        if not uvx:
            return self._timed_result(
                status=EngineStatus.not_installed,
                started=started,
                summary="需要 uv/uvx 以运行 skilltotal CLI",
                degraded_reason="uvx_missing",
            )

        target: str | None = None
        if ctx.workspace.exists():
            target = str(ctx.workspace)
        elif ctx.source_url and "github.com" in ctx.source_url:
            target = ctx.source_url.split("/blob/")[0].split("/tree/")[0]

        if not target:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillTotal 需要本地目录或 git URL",
                degraded_reason="no_scannable_source",
            )

        cmd = [
            uvx,
            "--from",
            "skilltotal==1.38.0",
            "skilltotal",
            "scan",
            "--json",
            target,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except asyncio.TimeoutError:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillTotal 超时",
                degraded_reason="timeout",
            )
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillTotal 执行失败",
                error=str(exc),
                degraded_reason="exec_failed",
            )

        text = stdout.decode("utf-8", errors="replace").strip()
        if proc.returncode not in (0, 1) and not text:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillTotal 无输出",
                error=stderr.decode("utf-8", errors="replace")[:800],
                degraded_reason="cli_error",
            )

        try:
            # JSON may be preceded by logs; find first '{'
            idx = text.find("{")
            data = json.loads(text[idx:]) if idx >= 0 else None
        except json.JSONDecodeError:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="无法解析 SkillTotal JSON",
                error=text[:500] or stderr.decode("utf-8", errors="replace")[:500],
                degraded_reason="parse_error",
            )

        if not isinstance(data, dict):
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillTotal 返回非对象 JSON",
                degraded_reason="parse_error",
            )

        findings: list[Finding] = []
        for item in data.get("findings") or []:
            sev = str(item.get("severity") or "unknown").lower()
            try:
                severity = Severity(sev)
            except ValueError:
                severity = Severity.unknown
            loc = item.get("file")
            if item.get("line_start"):
                loc = f"{loc}:{item.get('line_start')}" if loc else str(item.get("line_start"))
            findings.append(
                Finding(
                    title=item.get("title") or item.get("rule") or item.get("id") or "Finding",
                    severity=severity,
                    description=item.get("message") or item.get("summary"),
                    evidence=item.get("snippet"),
                    location=loc,
                    category=item.get("category"),
                )
            )

        risk_level = data.get("risk_level") or (data.get("verdict") or {}).get("level")
        risk_score = data.get("risk_score")
        status = self.map_risk_status(str(risk_level) if risk_level else None, float(risk_score) if isinstance(risk_score, (int, float)) else None)
        headline = (data.get("verdict") or {}).get("headline") or data.get("summary")
        return self._timed_result(
            status=status,
            started=started,
            summary=str(headline) if headline else f"risk={risk_level}",
            risk_score=float(risk_score) if isinstance(risk_score, (int, float)) else None,
            risk_level=str(risk_level) if risk_level else None,
            findings=findings[:50],
            raw={
                "risk_score": data.get("risk_score"),
                "risk_level": data.get("risk_level"),
                "verdict": data.get("verdict"),
                "findings_count": len(data.get("findings") or []),
                "metadata": data.get("metadata"),
            },
        )
