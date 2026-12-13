from __future__ import annotations

import time

from ..models import EngineStatus
from .base import ScanContext, ScannerAdapter


class SkillRiskAdapter(ScannerAdapter):
    """Client-local scanner — link-out only (no server-side scan)."""

    engine_id = "skillrisk"
    engine_name = "SkillRisk"
    category = "link_out"
    homepage = "https://skillrisk.org/"

    async def scan(self, ctx: ScanContext) -> EngineResult:
        started = time.perf_counter()
        return self._timed_result(
            status=EngineStatus.link_out,
            started=started,
            summary="SkillRisk 为纯浏览器端扫描，数据不离开设备 — 请在官网粘贴/上传",
            degraded_reason="client_local_only",
            external_url=self.homepage,
        )
