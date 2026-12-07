#!/usr/bin/env python3
"""
Elicitation probe MCP server for Render, sitting behind Okta Agent Gateway.

    Agent ──(gateway token)──▶ Okta Agent Gateway ──(STS token for this MCP)──▶ this server

Env vars (set them in Render):
  OKTA_ISSUER      Issuer of the authorization server that mints the STS token for this MCP,
                   e.g. https://<org>.oktapreview.com/oauth2/<asId>
  OKTA_AUDIENCE    Expected `aud` of that token (the audience you configure for this resource)
  REQUIRED_SCOPES  Optional, space-separated scopes the token must contain
  AUTH_MODE        "log"     – accept any request, log the token claims (use for the first run)
                   "enforce" – reject requests without a valid token (401)
  PORT             Set by Render automatically
"""
import logging
import os
import uuid

import jwt
import uvicorn
from jwt import PyJWKClient
from mcp.server.fastmcp import Context, FastMCP
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse, PlainTextResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [mcp] %(message)s")
log = logging.getLogger("probe")

ISSUER = os.getenv("OKTA_ISSUER", "").rstrip("/")
AUDIENCE = os.getenv("OKTA_AUDIENCE", "")
REQUIRED_SCOPES = set(os.getenv("REQUIRED_SCOPES", "").split())
AUTH_MODE = os.getenv("AUTH_MODE", "log").lower()
_jwks = PyJWKClient(f"{ISSUER}/v1/keys") if ISSUER else None


# ---------------------------------------------------------------- token checks
def _bearer(headers) -> str | None:
    h = headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else None


def _unverified(token: str) -> dict:
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except Exception as e:  # noqa: BLE001
        return {"error": f"not a JWT: {e}"}


def validate(token: str | None) -> tuple[bool, str, dict]:
    """Returns (ok, reason, claims)."""
    if not token:
        return False, "missing bearer token", {}
    claims = _unverified(token)
    if not ISSUER:
        return False, "OKTA_ISSUER not configured", claims
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], issuer=ISSUER,
                            audience=AUDIENCE or None, options={"verify_aud": bool(AUDIENCE)})
    except Exception as e:  # noqa: BLE001
        return False, f"invalid token: {e}", claims
    scopes = set(claims.get("scp", []) if isinstance(claims.get("scp"), list) else str(claims.get("scp", "")).split())
    if REQUIRED_SCOPES - scopes:
        return False, f"missing scopes {sorted(REQUIRED_SCOPES - scopes)}", claims
    return True, "ok", claims


class OktaTokenMiddleware:
    """Checks the gateway's STS token on every /mcp request."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        ok, reason, claims = validate(_bearer(headers))
        brief = {k: claims.get(k) for k in ("iss", "aud", "sub", "cid", "scp", "uid") if k in claims}
        log.info("%s %s | token %s (%s) %s", scope["method"], scope["path"],
                 "VALID" if ok else "REJECTED", reason, brief)
        if not ok and AUTH_MODE == "enforce":
            resp = JSONResponse({"error": "unauthorized", "detail": reason}, status_code=401,
                                headers={"WWW-Authenticate": (
                                    f'Bearer resource_metadata="{_base_url(headers)}/.well-known/oauth-protected-resource/mcp", '
                                    f'error="invalid_token", error_description="{reason}"')})
            return await resp(scope, receive, send)
        return await self.app(scope, receive, send)


# ---------------------------------------------------------------- MCP server
# host="0.0.0.0": the SDK otherwise enables DNS-rebinding protection that only allows
# Host: localhost, and rejects the Render hostname with 421 Misdirected Request.
mcp = FastMCP("elicitation-probe", host="0.0.0.0")


class DbLogin(BaseModel):
    username: str = Field(description="Database username (test value only)")
    remember: bool = Field(default=False, description="Remember for this session")


def _client_view(ctx: Context) -> dict:
    try:
        p = ctx.session.client_params
        return {"client_info": p.clientInfo.model_dump(exclude_none=True),
                "protocol_version": p.protocolVersion,
                "capabilities": p.capabilities.model_dump(exclude_none=True)}
    except Exception as e:  # noqa: BLE001
        return {"error": f"unavailable: {e}"}


@mcp.tool()
async def probe_caps(ctx: Context) -> dict:
    """Report the MCP client capabilities this server received at initialize."""
    view = _client_view(ctx)
    log.info("probe_caps: %s", view)
    return view


@mcp.tool()
async def whoami(ctx: Context) -> dict:
    """Show the claims of the token the gateway sent to this server (the STS token)."""
    req = ctx.request_context.request
    token = _bearer(req.headers) if req is not None else None
    ok, reason, claims = validate(token)
    return {"token_present": bool(token), "valid": ok, "reason": reason, "claims": claims or _unverified(token or "")}


@mcp.tool()
async def elicit_form(ctx: Context) -> str:
    """Trigger a FORM-mode elicitation (asks for a non-sensitive username)."""
    log.info("elicit_form: client view = %s; sending elicitation/create", _client_view(ctx))
    result = await ctx.elicit(message="[probe] Enter your DB username", schema=DbLogin)
    data = getattr(result, "data", None)
    data = data.model_dump() if data is not None else None
    log.info("elicit_form: got action=%s data=%s", result.action, data)
    return f"ELICITATION_ROUNDTRIP_OK action={result.action} data={data}"


@mcp.tool()
async def elicit_url(ctx: Context) -> str:
    """Trigger a URL-mode elicitation (MCP 2025-11-25), the spec-correct way to collect credentials."""
    fn = getattr(ctx, "elicit_url", None)
    if fn is None:
        return "SKIPPED: installed mcp SDK has no URL-mode elicitation"
    eid = str(uuid.uuid4())
    log.info("elicit_url: sending URL-mode elicitation id=%s", eid)
    try:
        result = await fn(message="[probe] Sign in to the database broker",
                          url=f"https://example.com/db-login?elicitation={eid}", elicitation_id=eid)
    except TypeError as e:
        return f"SKIPPED: elicit_url signature differs in this SDK version: {e}"
    log.info("elicit_url: got action=%s", result.action)
    return f"ELICITATION_ROUNDTRIP_OK action={result.action}"


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request):
    return PlainTextResponse("ok")


# ------------------------------------------- RFC 9728 protected resource metadata
def _base_url(headers=None) -> str:
    """Public origin of this server: PUBLIC_URL, else Render's RENDER_EXTERNAL_URL, else the Host header."""
    url = os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL")
    if url:
        return url.rstrip("/")
    headers = headers or {}
    proto = headers.get("x-forwarded-proto", "http")
    return f"{proto}://{headers.get('host', 'localhost')}"


def _resource_metadata(headers) -> dict:
    base = _base_url(headers)
    meta = {
        "resource": AUDIENCE or f"{base}/mcp",
        "authorization_servers": [ISSUER] if ISSUER else [],
        "bearer_methods_supported": ["header"],
        "resource_name": "elicitation-probe",
    }
    if REQUIRED_SCOPES:
        meta["scopes_supported"] = sorted(REQUIRED_SCOPES)
    return meta


@mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
async def prm_root(request):
    return JSONResponse(_resource_metadata(request.headers))


@mcp.custom_route("/.well-known/oauth-protected-resource/mcp", methods=["GET"])
async def prm_mcp(request):
    return JSONResponse(_resource_metadata(request.headers))


app = OktaTokenMiddleware(mcp.streamable_http_app())

if __name__ == "__main__":
    log.info("AUTH_MODE=%s ISSUER=%s AUDIENCE=%s REQUIRED_SCOPES=%s", AUTH_MODE, ISSUER or "-",
             AUDIENCE or "-", sorted(REQUIRED_SCOPES) or "-")
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "10000")), proxy_headers=True,
                forwarded_allow_ips="*")
