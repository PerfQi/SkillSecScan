#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.local/bin:${PATH}"
cd "$ROOT/backend"
python3 -m pip install -q -r requirements.txt --user
PYTHONPATH="$ROOT/backend" python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
