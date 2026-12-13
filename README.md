# SkillSecScan

VirusTotal-style **Skill security audit aggregator**.

Paste a **GitHub** skill URL (`github.com` / `raw.githubusercontent.com`), paste content, or upload a file/zip. The backend fans out to multiple scanners in parallel and shows an aggregated multi-engine report. **Engines never invent fake results** — unavailable scanners are marked `degraded`, `not_installed`, or `link_out` with a clear reason. URL fetches are limited to GitHub hosts (no open proxy).

Repo: https://github.com/PerfQi/SkillSecScan

## Quick start

**Published / production host uses the Node server** (`npm start`), which verifies Cursor identity with `cursor/identity.js`. Prefer that path for anything beyond local development.

```bash
# Recommended local / publish-shaped host
npm install && npm run build && npm start   # :3000
```

Optional FastAPI backend (local only; bind loopback). Without `CURSOR_APP_ID` it uses a simulated owner; with `CURSOR_APP_ID` it **cryptographically verifies** Cursor identity JWTs (JWKS + aud/iss/exp) the same way as the Node host — forged headers are rejected.

```bash
cd backend
python3 -m pip install -r requirements.txt --user
# optional: install uv for SkillTotal / local CLIs
# curl -LsSf https://astral.sh/uv/install.sh | sh

uvicorn app.main:app --app-dir . --reload --host 127.0.0.1 --port 8000

# Frontend (dev)
cd ../frontend && npm install && npm run dev
```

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
