from __future__ import annotations

from pathlib import Path


def safe_filename(name: str | None, default: str = "SKILL.md") -> str:
    base = Path(name or default).name
    if not base or base in {".", ".."} or "/" in base or "\\" in base:
        return default
    # Keep names short and printable
    base = base[:180]
    return base


def resolve_under(root: Path, *parts: str) -> Path:
    """Join parts under root; raise ValueError if the result escapes root."""
    root_r = root.resolve()
    candidate = (root_r.joinpath(*parts)).resolve()
    try:
        candidate.relative_to(root_r)
    except ValueError as exc:
        raise ValueError("path escapes workspace") from exc
    return candidate
