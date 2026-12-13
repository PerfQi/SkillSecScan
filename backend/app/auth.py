from __future__ import annotations

import os
from typing import Any

import jwt
from fastapi import HTTPException, Request
from jwt import PyJWKClient

DEFAULT_ISSUER = "https://api.cursor.com/apps/identity"
CLOCK_TOLERANCE_SECONDS = 60

# Cache one JWKS client per issuer for process lifetime.
_JWKS: dict[str, PyJWKClient] = {}


def _header_value(request: Request, name: str) -> str | None:
    return request.headers.get(name) or request.headers.get(name.lower())


def _jwks_client(issuer: str) -> PyJWKClient:
    issuer = issuer.rstrip("/")
    client = _JWKS.get(issuer)
    if client is None:
        # Platform JWKS lives at {issuer}/keys (same as cursor/identity.js).
        client = PyJWKClient(
            f"{issuer}/keys",
            cache_keys=True,
            lifespan=3600,
            timeout=5,
        )
        _JWKS[issuer] = client
    return client


def _verify_cursor_token(token: str, *, source: str) -> dict[str, Any]:
    """
    Verify a Cursor app identity JWT (RS256) the same way cursor/identity.js does:
    signature via issuer JWKS, iss, aud=CURSOR_APP_ID, exp/nbf.
    Returns claims on success; raises HTTPException on failure.
    """
    app_id = (os.environ.get("CURSOR_APP_ID") or "").strip()
    if not app_id:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "app_id_unset"},
        )

    issuer = (os.environ.get("CURSOR_APP_IDENTITY_ISSUER") or DEFAULT_ISSUER).strip().rstrip("/")

    try:
        signing_key = _jwks_client(issuer).get_signing_key_from_jwt(token)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "issuer_unreachable_or_unknown_key"},
        ) from exc

    try:
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=app_id,
            issuer=issuer,
            leeway=CLOCK_TOLERANCE_SECONDS,
            options={
                "require": ["exp", "sub", "iss", "aud"],
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "expired"},
        ) from exc
    except jwt.InvalidAudienceError as exc:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "wrong_audience"},
        ) from exc
    except jwt.InvalidIssuerError as exc:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "wrong_issuer"},
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "bad_signature_or_claims"},
        ) from exc

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"X-Auth-Reason": "invalid_claims"},
        )

    # v2 tokens must declare kind; legacy person header tokens may omit it.
    if source == "v2":
        kind = claims.get("kind")
        ver = claims.get("ver")
        if kind not in {"person", "key"} or ver not in (2, "2"):
            raise HTTPException(
                status_code=401,
                detail="authentication required",
                headers={"X-Auth-Reason": "invalid_claims"},
            )

    return claims


def _local_dev_allowed() -> bool:
    return not (os.environ.get("CURSOR_APP_ID") or "").strip() and not (os.environ.get("VERCEL") or "").strip()


async def require_owner(request: Request) -> str:
    """
    Return an opaque owner id (JWT `sub`) for the caller.

    Production (CURSOR_APP_ID or VERCEL set): cryptographically verify the
    Cursor identity JWT — never trust an unverified payload.

    Local development (neither env set): allow the simulated owner `user:dev`
    only when no identity header is present. A forged header cannot impersonate
    another owner without a valid signature / app id.
    """
    v2 = _header_value(request, "x-cursor-identity-v2")
    person = _header_value(request, "x-cursor-identity")

    if v2:
        if _local_dev_allowed():
            # Match cursor/identity.js: without CURSOR_APP_ID, verification fails closed.
            raise HTTPException(
                status_code=401,
                detail="authentication required",
                headers={"X-Auth-Reason": "app_id_unset"},
            )
        claims = _verify_cursor_token(v2, source="v2")
        return str(claims["sub"])

    if person:
        if _local_dev_allowed():
            raise HTTPException(
                status_code=401,
                detail="authentication required",
                headers={"X-Auth-Reason": "app_id_unset"},
            )
        claims = _verify_cursor_token(person, source="person")
        return str(claims["sub"])

    if _local_dev_allowed():
        return "user:dev"

    raise HTTPException(
        status_code=401,
        detail="authentication required",
        headers={"X-Auth-Reason": "missing_header"},
    )
