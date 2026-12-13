# SkillSecScan

VirusTotal-style **Skill security audit aggregator**.

Paste a **GitHub** skill URL (`github.com` / `raw.githubusercontent.com`), paste content, or upload a file/zip. The backend fans out to multiple scanners in parallel and shows an aggregated multi-engine report. **Engines never invent fake results** — unavailable scanners are marked `degraded`, `not_installed`, or `link_out` with a clear reason. URL fetches are limited to GitHub hosts (no open proxy).

Repo: https://github.com/PerfQi/SkillSecScan

## Quick start

```bash
# Backend
cd backend
python3 -m pip install -r requirements.txt --user
# optional: install uv for SkillTotal / local CLIs
# curl -LsSf https://astral.sh/uv/install.sh | sh

uvicorn app.main:app --app-dir . --reload --host 127.0.0.1 --port 8000
# or from repo root:
# PYTHONPATH=backend python3 -m uvicorn app.main:app --app-dir backend --reload --port 8000

# Frontend (dev)
cd frontend
npm install
npm run dev
```

Production-style (API serves built UI):

```bash
cd frontend && npm install && npm run build
cd ../backend && python3 -m pip install -r requirements.txt --user
PYTHONPATH=. python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000

## API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | Health |
| GET | `/api/engines` | Engine catalog |
| POST | `/api/scans/url` | `{ "url": "..." }` |
| POST | `/api/scans/paste` | `{ "content": "...", "filename": "SKILL.md" }` |
| POST | `/api/scans/upload` | multipart file |
| GET | `/api/scans/{id}` | Job + engine results |
| GET | `/api/scans` | Recent jobs |

## Scanner adapters

| Engine | Mode | Notes |
|--------|------|-------|
| **SkillAudit** | Live HTTP | `POST /scan/url` & `/scan/content` |
| **skills.sh Audits** | Live lookup | Existing catalog audits via `/api/audit` (not arbitrary paste) |
| **SkillTotal** | Live via CLI | `uvx skilltotal scan --json` when `uv`/`uvx` present |
| **Snyk Agent Scan (Labs)** | Best-effort | Web analysis API often `401` for automation → `degraded` |
| **SkillSecurity** | Degraded | API needs Cloudflare Turnstile → link-out |
| **UNPWNED** | Degraded without key | Needs `UNPWNED_API_KEY`; Cloudflare blocks anonymous |
| **SkillRisk** | Link-out | Client-local browser scanner only |
| **Cisco skill-scanner** | Local | Via `uvx`; needs `SKILLSCAN_API_KEY` / `VT_API_KEY` for analyzers |
| **NVIDIA SkillSpector** | Local | Via `uvx skillspector scan --no-llm` when installed |
| **Snyk CLI (Agent Scan)** | Local | Discovery-oriented; may not map 1:1 to uploads |

Optional env vars: see `.env.example`.

## Architecture

- `backend/app` — FastAPI, SQLite jobs, parallel adapter plugins
- `backend/app/adapters/` — one module per scanner
- `frontend/` — React + Vite UI (Chinese copy, English engine names)

## License

MIT
