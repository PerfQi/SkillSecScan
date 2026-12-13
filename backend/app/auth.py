from __future__ import annotations

import base64
import json
import os
from typing import Any

from fastapi import HTTPException, Request


def _b64url_json(segment: str) -> dict[str, Any]:
    pad = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    return json.loads(raw.decode("utf-8"))


def _header_value(request: Request, name: str) -> str | None:
    return request.headers.get(name) or request.headers.get(name.lower())


def _decode_unverified_sub(token: str) -> str | None:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return None
        payload = _b64url_json(parts[1])
        sub = payload.get("sub")
        return str(sub) if sub else None
    except Exception:  # noqa: BLE001
        return None


async def require_owner(request: Request) -> str:
    """
    Return an opaque owner id for the caller.

    On the published Cursor host, private/team apps already gate unsigned traffic.
    We still require an identity header (or local simulated owner) so jobs stay
    scoped per viewer and anonymous API use is rejected at the app layer.
    """
    app_id = (os.environ.get("CURSOR_APP_ID") or "").strip()
    token = _header_value(request, "x-cursor-identity-v2") or _header_value(
        request, "x-cursor-identity"
    )

    if token:
        sub = _decode_unverified_sub(token)
        if sub:
            # Published host already verified the JWT at the gate; we bind jobs to sub.
            # When CURSOR_APP_ID is unset (local), still accept the simulated header path.
            return sub

    if not app_id and not os.environ.get("VERCEL"):
        # Local FastAPI / Node-less development without identity headers.
        return "user:dev"

    raise HTTPException(status_code=401, detail="authentication required")
