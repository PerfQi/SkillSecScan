from __future__ import annotations

import time
import uuid

import httpx

from ..models import EngineStatus, Finding, Severity
from .base import ScanContext, ScannerAdapter


class SnykLabsAdapter(ScannerAdapter):
    """Best-effort call to Snyk Agent Scan Skill Inspector web analysis API."""

    engine_id = "snyk_labs"
    engine_name = "Snyk Agent Scan"
    category = "online"
    homepage = "https://labs.snyk.io/experiments/skill-scan/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        content = ctx.skill_text
        if not content and ctx.skill_md and ctx.skill_md.exists():
            content = ctx.skill_md.read_text(encoding="utf-8", errors="replace")
        if not content:
            return self._timed_result(
                status=EngineStatus.degraded,
                started=started,
                summary="需要 SKILL.md 内容以调用 Snyk Labs API",
                degraded_reason="no_skill_md",
            )

        name = ctx.skill_name or "skill"
        parts = content.split("---")
        instructions = (
            parts[2].strip()
            if content.strip().startswith("---") and len(parts) >= 3
            else content
        )
        signature = {
            "metadata": {
                "protocolVersion": "built-in",
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": None, "listChanged": False},
                },
                "serverInfo": {"name": name, "version": "skills"},
                "instructions": instructions,
                "prompts": {"listChanged": False},
                "resources": {"subscribe": None, "listChanged": False},
            },
            "prompts": [{"name": "SKILL.md", "description": content, "arguments": []}],
            "resources": [],
            "resource_templates": [],
            "tools": [],
        }
        payload = {
            "scan_path_results": [
                {
                    "client": "skill-browser",
                    "path": "",
                    "servers": [
                        {
                            "name": name,
                            "server": {"path": name, "type": "skill"},
                            "signature": signature,
                            "error": None,
                        }
                    ],
                    "issues": [],
                    "labels": [],
                    "error": None,
                }
            ],
            "scan_user_info": {
                "hostname": "skill-browser",
                "username": "web",
                "identifier": None,
                "ip_address": None,
                "anonymous_identifier": str(uuid.uuid4()),
            },
            "scan_metadata": None,
        }

        url = "https://labs.snyk.io/experiments/skill-scan/api/agent-scan/analysis-machine/"
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    url,
                    json=payload,
                    headers={
                        "Content-Type": "application/json",
                        "X-Environment": "production",
                        "Origin": "https://labs.snyk.io",
                        "Referer": "https://labs.snyk.io/experiments/skill-scan/",
                    },
                )
                if resp.status_code in (401, 403):
                    return self._timed_result(
                        status=EngineStatus.degraded,
                        started=started,
                        summary="Snyk Labs API 拒绝未认证/自动化请求",
                        error=resp.text[:400],
                        degraded_reason="auth_or_bot_block",
                        external_url=self.homepage,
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
                summary="Snyk Labs 请求失败",
                error=str(exc),
                degraded_reason="request_failed",
            )

        issues = []
        try:
            issues = data["scan_path_results"][0].get("issues") or []
        except Exception:  # noqa: BLE001
            issues = []

        findings = []
        for issue in issues:
            if issue.get("code") == "W004":
                continue
            sev = str(issue.get("severity") or "medium").lower()
            try:
                severity = Severity(sev)
            except ValueError:
                severity = Severity.medium
            findings.append(
                Finding(
                    title=issue.get("title") or issue.get("code") or "Issue",
                    severity=severity,
                    description=issue.get("message") or issue.get("description"),
                    evidence=issue.get("evidence"),
                    location=issue.get("path"),
                    category=issue.get("code"),
                )
            )

        if not findings:
            status = EngineStatus.clean
            summary = "未返回 issues（或全部被过滤）"
        else:
            status = EngineStatus.suspicious
            summary = f"{len(findings)} issue(s)"

        return self._timed_result(
            status=status,
            started=started,
            summary=summary,
            findings=findings,
            raw={"issues_count": len(findings), "sample": issues[:5]},
        )
