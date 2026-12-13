from __future__ import annotations

import re
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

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


async def materialize_from_url(url: str, workspace: Path) -> dict:
    workspace.mkdir(parents=True, exist_ok=True)
    url = url.strip()
    skill_name = None
    owner_repo = None
    github_skill_url = None
    skill_text = None
    skill_md_path = None
    source_url = url

    blob = GITHUB_BLOB_RE.match(url)
    tree = GITHUB_TREE_RE.match(url)
    repo_m = GITHUB_REPO_RE.match(url)

    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        if blob:
            owner, repo, ref, path = blob.group("owner"), blob.group("repo"), blob.group("ref"), blob.group("path")
            owner_repo = f"{owner}/{repo}"
            github_skill_url = url
            raw = github_raw_url(owner, repo, ref, path)
            resp = await client.get(raw)
            resp.raise_for_status()
            text = resp.text
            dest = workspace / Path(path).name
            if not dest.name.lower().endswith(".md"):
                dest = workspace / "SKILL.md"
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
            # Prefer SKILL.md under the tree path
            raw = github_raw_url(owner, repo, ref, f"{path.rstrip('/')}/SKILL.md")
            resp = await client.get(raw)
            if resp.status_code == 404:
                raw = github_raw_url(owner, repo, ref, path.rstrip("/"))
                resp = await client.get(raw)
            resp.raise_for_status()
            text = resp.text
            dest = workspace / "SKILL.md"
            dest.write_text(text, encoding="utf-8")
            skill_md_path = dest
            skill_text = text
            source_url = raw
            skill_name = Path(path.rstrip("/")).name
        elif repo_m:
            owner, repo = repo_m.group("owner"), repo_m.group("repo")
            owner_repo = f"{owner}/{repo}"
            github_skill_url = url
            # Try common locations
            candidates = [
                "SKILL.md",
                "skills/SKILL.md",
                ".claude/skills/SKILL.md",
            ]
            text = None
            for c in candidates:
                raw = github_raw_url(owner, repo, "main", c)
                resp = await client.get(raw)
                if resp.status_code == 200:
                    text = resp.text
                    source_url = raw
                    break
            if text is None:
                raw = github_raw_url(owner, repo, "master", "SKILL.md")
                resp = await client.get(raw)
                resp.raise_for_status()
                text = resp.text
                source_url = raw
            dest = workspace / "SKILL.md"
            dest.write_text(text, encoding="utf-8")
            skill_md_path = dest
            skill_text = text
            skill_name = repo
        else:
            # raw URL or marketplace / arbitrary
            resp = await client.get(url)
            resp.raise_for_status()
            ctype = resp.headers.get("content-type", "")
            if "zip" in ctype or url.endswith(".zip"):
                zpath = workspace / "upload.zip"
                zpath.write_bytes(resp.content)
                _extract_zip(zpath, workspace)
                skill_md_path = _find_skill_md(workspace)
                skill_text = skill_md_path.read_text(encoding="utf-8", errors="replace") if skill_md_path else None
            else:
                text = resp.text
                dest = workspace / "SKILL.md"
                dest.write_text(text, encoding="utf-8")
                skill_md_path = dest
                skill_text = text
            parsed = urlparse(url)
            skill_name = Path(parsed.path).stem or "skill"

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
    dest = workspace / (filename or "SKILL.md")
    dest.write_text(content, encoding="utf-8")
    name = None
    m = re.search(r"^name:\s*[\"']?([^\"'\n]+)", content, re.M)
    if m:
        name = m.group(1).strip()
    return {
        "skill_name": name or dest.stem,
        "owner_repo": None,
        "github_skill_url": None,
        "source_url": None,
        "skill_text": content,
        "skill_md": str(dest),
        "display": filename or "SKILL.md",
    }


def materialize_from_upload(data: bytes, filename: str, workspace: Path) -> dict:
    workspace.mkdir(parents=True, exist_ok=True)
    name = filename or "upload.bin"
    if name.lower().endswith(".zip"):
        zpath = workspace / "upload.zip"
        zpath.write_bytes(data)
        _extract_zip(zpath, workspace)
        skill_md = _find_skill_md(workspace)
        skill_text = skill_md.read_text(encoding="utf-8", errors="replace") if skill_md else None
        display = name
    else:
        dest = workspace / (name if name.lower().endswith((".md", ".txt")) else "SKILL.md")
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
            # prevent zip slip
            target = (workspace / info.filename).resolve()
            if not str(target).startswith(str(workspace.resolve())):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))


def _find_skill_md(workspace: Path) -> Path | None:
    direct = workspace / "SKILL.md"
    if direct.exists():
        return direct
    matches = list(workspace.rglob("SKILL.md"))
    return matches[0] if matches else None
