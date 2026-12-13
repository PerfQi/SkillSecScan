from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from pathlib import Path

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


def _find_uvx() -> str | None:
    uvx = shutil.which("uvx")
    if uvx:
        return uvx
    candidate = Path.home() / ".local" / "bin" / "uvx"
    return str(candidate) if candidate.exists() else None


class CiscoSkillScannerAdapter(ScannerAdapter):
    engine_id = "cisco_skill_scanner"
    engine_name = "Cisco skill-scanner"
    category = "local"
    homepage = "https://pypi.org/project/skill-scanner/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        uvx = _find_uvx()
        if not uvx:
            return self._timed_result(
                status=EngineStatus.not_installed,
                started=started,
                summary="uvx 未安装，无法拉取 skill-scanner",
            )
        if not ctx.workspace.exists():
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="需要本地 workspace",
                degraded_reason="no_workspace",
            )

        # Without LLM/VT keys the scanner reports no analyzers — surface that honestly.
        has_llm = bool(os.environ.get("SKILLSCAN_API_KEY") or os.environ.get("OPENAI_API_KEY"))
        has_vt = bool(os.environ.get("VT_API_KEY"))
        if not has_llm and not has_vt:
            # Still verify the package is installable
            try:
                proc = await asyncio.create_subprocess_exec(
                    uvx,
                    "--from",
                    "skill-scanner",
                    "skill-scanner",
                    "--version",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                await asyncio.wait_for(proc.communicate(), timeout=60)
            except Exception as exc:  # noqa: BLE001
                return self._timed_result(
                    status=EngineStatus.not_installed,
                    started=started,
                    summary="skill-scanner 不可用",
                    error=str(exc),
                )
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="已检测到 skill-scanner，但未配置 SKILLSCAN_API_KEY / VT_API_KEY，无法启用分析器",
                degraded_reason="analyzers_need_api_keys",
            )

        cmd = [
            uvx,
            "--from",
            "skill-scanner",
            "skill-scanner",
            "scan",
            "--path",
            str(ctx.workspace),
        ]
        if not has_llm:
            cmd.append("--no-ai")
        if not has_vt:
            cmd.append("--no-vt")
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="skill-scanner 执行失败",
                error=str(exc),
                degraded_reason="exec_failed",
            )
        text = stdout.decode("utf-8", errors="replace")
        err = stderr.decode("utf-8", errors="replace")
        return self._timed_result(
            status=EngineStatus.suspicious if proc.returncode else EngineStatus.clean,
            started=started,
            summary="CLI 完成（见 raw 输出摘要）",
            raw={"stdout": text[:4000], "stderr": err[:1500], "returncode": proc.returncode},
        )


class NvidiaSkillSpectorAdapter(ScannerAdapter):
    engine_id = "nvidia_skillspector"
    engine_name = "NVIDIA SkillSpector"
    category = "local"
    homepage = "https://pypi.org/project/skillspector/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        uvx = _find_uvx()
        if not uvx:
            return self._timed_result(
                status=EngineStatus.not_installed,
                started=started,
                summary="uvx 未安装，无法拉取 skillspector",
            )
        target = str(ctx.workspace) if ctx.workspace.exists() else None
        if not target:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="需要本地 workspace",
                degraded_reason="no_workspace",
            )

        out_file = ctx.workspace / ".skillspector-report.json"
        cmd = [
            uvx,
            "--from",
            "skillspector",
            "skillspector",
            "scan",
            target,
            "--no-llm",
            "--format",
            "json",
            "--output",
            str(out_file),
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="SkillSpector 执行失败",
                error=str(exc),
                degraded_reason="exec_failed",
            )

        data = None
        if out_file.exists():
            try:
                data = json.loads(out_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = None
        if data is None:
            text = stdout.decode("utf-8", errors="replace")
            idx = text.find("{")
            if idx >= 0:
                try:
                    data = json.loads(text[idx:])
                except json.JSONDecodeError:
                    data = None

        if not isinstance(data, dict):
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="无法解析 SkillSpector 报告",
                error=stderr.decode("utf-8", errors="replace")[:500],
                degraded_reason="parse_error",
            )

        assessment = data.get("risk_assessment") or {}
        severity = str(assessment.get("severity") or "unknown")
        score = assessment.get("score")
        status = self.map_risk_status(severity, float(score) if isinstance(score, (int, float)) else None)
        findings = []
        for issue in (data.get("issues") or [])[:40]:
            sev = str(issue.get("severity") or "medium").lower()
            try:
                sev_e = Severity(sev)
            except ValueError:
                sev_e = Severity.medium
            loc = issue.get("location") or {}
            location = None
            if isinstance(loc, dict):
                location = f"{loc.get('file')}:{loc.get('start_line')}"
            findings.append(
                Finding(
                    title=issue.get("pattern") or issue.get("id") or "Issue",
                    severity=sev_e,
                    description=issue.get("explanation") or issue.get("finding"),
                    evidence=issue.get("finding"),
                    location=location,
                    category=issue.get("category"),
                )
            )
        return self._timed_result(
            status=status,
            started=started,
            summary=str(assessment.get("recommendation") or severity),
            risk_score=float(score) if isinstance(score, (int, float)) else None,
            risk_level=severity,
            findings=findings,
            raw={"risk_assessment": assessment, "issues_count": len(data.get("issues") or [])},
        )


class SnykCliAdapter(ScannerAdapter):
    engine_id = "snyk_cli"
    engine_name = "Snyk CLI (Agent Scan)"
    category = "local"
    homepage = "https://pypi.org/project/snyk-agent-scan/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        uvx = _find_uvx()
        if not uvx:
            return self._timed_result(
                status=EngineStatus.not_installed,
                started=started,
                summary="uvx 未安装，无法拉取 snyk-agent-scan",
            )

        # Agent Scan primarily discovers installed agent skills / MCP configs.
        # Pointing at an arbitrary upload is best-effort.
        cmd = [
            uvx,
            "--from",
            "snyk-agent-scan",
            "snyk-agent-scan",
            "scan",
            "--json",
            "--skills",
            "--show-analysis-results",
        ]
        if ctx.workspace.exists():
            # Not always accepted as CONFIG_FILE; still attempt discovery mode.
            pass
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(ctx.workspace) if ctx.workspace.exists() else None,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        except Exception as exc:  # noqa: BLE001
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="snyk-agent-scan 执行失败",
                error=str(exc),
                degraded_reason="exec_failed",
            )

        out = stdout.decode("utf-8", errors="replace")
        err = stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and not out.strip():
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="Snyk Agent Scan CLI 未能扫描上传 workspace（偏重本机 agent/MCP 发现）",
                error=(err or out)[:800],
                degraded_reason="discovery_oriented_cli",
            )
        return self._timed_result(
            status=EngineStatus.clean if proc.returncode == 0 else EngineStatus.suspicious,
            started=started,
            summary="CLI 完成（本机发现模式，结果可能与上传 skill 无关）",
            raw={"stdout": out[:4000], "stderr": err[:1500], "returncode": proc.returncode},
            degraded_reason="discovery_oriented_cli" if "no" in err.lower() else None,
        )
