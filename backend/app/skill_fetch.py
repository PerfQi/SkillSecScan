from __future__ import annotations

import re
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

from .paths import resolve_under, safe_filename
from .safe_url import MAX_REDIRECTS, MAX_RESPONSE_BYTES, UnsafeUrlError, assert_public_host, validate_fetch_url

GITHUB_BLOB_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/blob/(?P<ref>[^/]+)/(?P<path>.+)"
)
GITHUB_TREE_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/tree/(?P<ref>[^/]+)/(?P<path>.+)"
)
GITHUB_REPO_RE = re.compile(
    r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/?$"
)


def github_raw_url(owner: str, repo: str, ref: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"


async def _safe_get(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """GET with host allowlist, public DNS checks, and validated redirects."""
    current = validate_fetch_url(url)
    for _ in range(MAX_REDIRECTS + 1):
        assert_public_host(urlparse(current).hostname or "")
        resp = await client.get(current, follow_redirects=False)
        if resp.status_code in {301, 302, 303, 307, 308}:
            loc = resp.headers.get("location")
            if not loc:
                raise UnsafeUrlError("redirect without location")
            # Absolute or relative Location
            if loc.startswith("http://") or loc.startswith("https://"):
                current = validate_fetch_url(loc)
            else:
                base = urlparse(current)
                if loc.startswith("/"):
                    current = validate_fetch_url(f"https://{base.hostname}{loc}")
                else:
                    raise UnsafeUrlError("unsupported relative redirect")
            continue
        resp.raise_for_status()
        # Cap body size
        content = resp.content
        if len(content) > MAX_RESPONSE_BYTES:
            raise UnsafeUrlError("response too large")
        return resp
    raise UnsafeUrlError("too many redirects")


async def materialize_from_url(url: str, workspace: Path) -> dict:
    workspace.mkdir(parents=True, exist_ok=True)
    url = url.strip()
    # Normalize scheme for pattern match; still only fetch via validate_fetch_url
    skill_name = None
    owner_repo = None
    github_skill_url = None
    skill_text = None
    skill_md_path = None
    source_url = url

    blob = GITHUB_BLOB_RE.match(url)
    tree = GITHUB_TREE_RE.match(url)
    repo_m = GITHUB_REPO_RE.match(url)

    async with httpx.AsyncClient(timeout=60.0, follow_redirects=False) as client:
        if blob:
            owner, repo, ref, path = blob.group("owner"), blob.group("repo"), blob.group("ref"), blob.group("path")
            owner_repo = f"{owner}/{repo}"
            github_skill_url = url
            raw = github_raw_url(owner, repo, ref, path)
            resp = await _safe_get(client, raw)
            text = resp.text
            dest = resolve_under(workspace, safe_filename(Path(path).name, "SKILL.md"))
            if not dest.name.lower().endswith(".md"):
                dest = resolve_under(workspace, "SKILL.md")
            dest.write_text(text, encoding="utf-8")
            skill_md_path = dest
            skill_text = text
            source_url = raw
            parts = Path(path).parts
            if len(parts) >= 2:
                skill_name = parts[-2] if parts[-1].lower() == "skill.md" else parts[-1]
            elif parts:
                skill_name = parts[0].removesuffix(".md")
        elif tree:
            owner, repo, ref, path = tree.group("owner"), tree.group("repo"), tree.group("ref"), tree.group("path")
            owner_repo = f"{owner}/{repo}"
            github_skill_url = url
            raw = github_raw_url(owner, repo, ref, f"{path.rstrip('/')}/SKILL.md")
            try:
                resp = await _safe_get(client, raw)
            except Exception:  # noqa: BLE001
                raw = github_raw_url(owner, repo, ref, path.rstrip("/"))
                resp = await _safe_get(client, raw)
            text = resp.text
            dest = resolve_under(workspace, "SKILL.md")
            dest.write_text(text, encoding="utf-8")
            skill_md_path = dest
            skill_text = text
            source_url = raw
            skill_name = Path(path.rstrip("/")).name
        elif repo_m:
            owner, repo = repo_m.group("owner"), repo_m.group("repo")
            owner_repo = f"{owner}/{repo}"
            github_skill_url = url
            candidates = [
                "SKILL.md",
                "skills/SKILL.md",
                ".claude/skills/SKILL.md",
            ]
            text = None
            for c in candidates:
                raw = github_raw_url(owner, repo, "main", c)
                try:
                    resp = await _safe_get(client, raw)
                    text = resp.text
                    source_url = raw
                    break
                except Exception:  # noqa: BLE001
                    continue
            if text is None:
                raw = github_raw_url(owner, repo, "master", "SKILL.md")
                resp = await _safe_get(client, raw)
                text = resp.text
                source_url = raw
            dest = resolve_under(workspace, "SKILL.md")
            dest.write_text(text, encoding="utf-8")
            skill_md_path = dest
            skill_text = text
            skill_name = repo
        else:
            # Only allowlisted hosts (GitHub family) — no open proxy
            safe = validate_fetch_url(url)
            resp = await _safe_get(client, safe)
            ctype = resp.headers.get("content-type", "")
            if "zip" in ctype or safe.endswith(".zip"):
                zpath = resolve_under(workspace, "upload.zip")
                zpath.write_bytes(resp.content)
                _extract_zip(zpath, workspace)
                skill_md_path = _find_skill_md(workspace)
                skill_text = skill_md_path.read_text(encoding="utf-8", errors="replace") if skill_md_path else None
            else:
                text = resp.text
                dest = resolve_under(workspace, "SKILL.md")
                dest.write_text(text, encoding="utf-8")
                skill_md_path = dest
                skill_text = text
            parsed = urlparse(safe)
            skill_name = Path(parsed.path).stem or "skill"
            source_url = safe

    return {
        "skill_name": skill_name,
        "owner_repo": owner_repo,
        "github_skill_url": github_skill_url,
        "source_url": source_url,
        "skill_text": skill_text,
        "skill_md": str(skill_md_path) if skill_md_path else None,
        "display": url,
    }


def materialize_from_paste(content: str, workspace: Path, filename: str = "SKILL.md") -> dict:
    workspace.mkdir(parents=True, exist_ok=True)
    if len(content) > 500_000:
        raise ValueError("content too large")
    name = safe_filename(filename, "SKILL.md")
    dest = resolve_under(workspace, name)
    dest.write_text(content, encoding="utf-8")
    parsed_name = None
    m = re.search(r"^name:\s*[\"']?([^\"'\n]+)", content, re.M)
    if m:
        parsed_name = m.group(1).strip()
    return {
        "skill_name": parsed_name or dest.stem,
        "owner_repo": None,
        "github_skill_url": None,
        "source_url": None,
        "skill_text": content,
        "skill_md": str(dest),
        "display": name,
    }


def materialize_from_upload(data: bytes, filename: str, workspace: Path) -> dict:
    workspace.mkdir(parents=True, exist_ok=True)
    if len(data) > 5 * 1024 * 1024:
        raise ValueError("file too large (max 5MB)")
    name = safe_filename(filename, "upload.bin")
    if name.lower().endswith(".zip"):
        zpath = resolve_under(workspace, "upload.zip")
        zpath.write_bytes(data)
        _extract_zip(zpath, workspace)
        skill_md = _find_skill_md(workspace)
        skill_text = skill_md.read_text(encoding="utf-8", errors="replace") if skill_md else None
        display = name
    else:
        dest_name = name if name.lower().endswith((".md", ".txt")) else "SKILL.md"
        dest = resolve_under(workspace, dest_name)
        dest.write_bytes(data)
        skill_md = dest
        skill_text = dest.read_text(encoding="utf-8", errors="replace")
        display = name
    skill_name = None
    if skill_text:
        m = re.search(r"^name:\s*[\"']?([^\"'\n]+)", skill_text, re.M)
        if m:
            skill_name = m.group(1).strip()
    return {
        "skill_name": skill_name or Path(display).stem,
        "owner_repo": None,
        "github_skill_url": None,
        "source_url": None,
        "skill_text": skill_text,
        "skill_md": str(skill_md) if skill_md else None,
        "display": display,
    }


def _extract_zip(zpath: Path, workspace: Path) -> None:
    with zipfile.ZipFile(zpath, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # prevent zip slip — only allow basename segments under workspace
            parts = Path(info.filename).parts
            if any(p in ("", ".", "..") for p in parts) or Path(info.filename).is_absolute():
                continue
            try:
                target = resolve_under(workspace, *parts)
            except ValueError:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            data = zf.read(info)
            if len(data) > MAX_RESPONSE_BYTES:
                continue
            target.write_bytes(data)


def _find_skill_md(workspace: Path) -> Path | None:
    direct = workspace / "SKILL.md"
    if direct.exists():
        return direct
    matches = list(workspace.rglob("SKILL.md"))
    return matches[0] if matches else None
