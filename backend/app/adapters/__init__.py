from __future__ import annotations

from .base import ScannerAdapter
from .local_scanners import (
    CiscoSkillScannerAdapter,
    NvidiaSkillSpectorAdapter,
    SnykCliAdapter,
)
from .skillaudit import SkillAuditAdapter
from .skillrisk import SkillRiskAdapter
from .skillsecurity import SkillSecurityAdapter
from .skills_sh import SkillsShAdapter
from .skilltotal import SkillTotalAdapter
from .snyk_labs import SnykLabsAdapter
from .unpwned import UnpwnedAdapter


def all_adapters() -> list[ScannerAdapter]:
    return [
        SnykLabsAdapter(),
        SkillsShAdapter(),
        SkillSecurityAdapter(),
        UnpwnedAdapter(),
        SkillTotalAdapter(),
        SkillAuditAdapter(),
        SkillRiskAdapter(),
        CiscoSkillScannerAdapter(),
        NvidiaSkillSpectorAdapter(),
        SnykCliAdapter(),
    ]
