"""
Single sign-on for the dashboard: OpenID Connect authorization code flow with PKCE.

The browser starts the sign-in and receives a one-time code; this module trades
the code for tokens, verifies the ID token, and issues an ordinary NEXUS
session. The identity provider's tokens never reach the browser.

The provider decides the role and organization through claims. Without a
recognised role there is no access: there is no default.
"""
from __future__ import annotations

import logging
import secrets

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from ..audit.logger import Actor, record
from ..config import get_settings
from ..db.models import User
from ..db.session import get_db
from ..policy.limiter import get_limiter
from .auth import create_session, decode_provider_token, discover_provider, refuse_limited, user_from_claims
from .schemas import SSOCallbackIn

logger = logging.getLogger("nexus.sso")
router = APIRouter(prefix="/api/auth/sso")


def provider() -> dict:
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_client_id):
        raise HTTPException(404, "single sign-on is not configured")
    try:
        return discover_provider()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("identity provider discovery failed: %s", type(exc).__name__)
        raise HTTPException(503, "the identity provider cannot be reached") from exc


@router.get("/config")
def sso_config():
    """What the sign-in page needs to start. Contains nothing secret."""
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_client_id):
        return {"enabled": False}
    return {"enabled": True, "client_id": s.oidc_client_id, "scope": "openid email profile"}


@router.get("/start")
def sso_start():
    """Looked up when the person clicks, so an unreachable provider cannot slow down the sign-in page."""
    return {"authorization_endpoint": provider()["authorization_endpoint"]}


@router.post("/callback")
def sso_callback(payload: SSOCallbackIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    ip = request.client.host if request.client else "unknown"
    if not get_limiter().hit(f"sso-ip:{ip}", 60, 300):
        refuse_limited()
    if payload.redirect_uri not in {f"{origin.rstrip('/')}/callback/" for origin in s.allowed_origins if origin != "*"}:
        raise HTTPException(400, "this dashboard address is not in NEXUS_ALLOWED_ORIGINS")
    form = {
        "grant_type": "authorization_code", "code": payload.code, "code_verifier": payload.code_verifier,
        "redirect_uri": payload.redirect_uri, "client_id": s.oidc_client_id,
    }
    if s.oidc_client_secret:
        form["client_secret"] = s.oidc_client_secret
    try:
        r = httpx.post(provider()["token_endpoint"], data=form, timeout=10)
        id_token = r.json().get("id_token") if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(503, "the identity provider cannot be reached") from exc
    if not id_token:
        raise HTTPException(401, "the identity provider did not accept this sign-in; please try again")
    try:
        claims = decode_provider_token(id_token, audience=s.oidc_client_id)
    except (jwt.PyJWTError, httpx.HTTPError, ValueError) as exc:
        logger.warning("rejected ID token: %s", type(exc).__name__)
        raise HTTPException(401, "the identity provider's answer could not be verified") from exc
    if not secrets.compare_digest(str(claims.get("nonce", "")), payload.nonce):
        raise HTTPException(401, "this sign-in does not belong to this browser; please try again")
    user: User | None = user_from_claims(db, claims)
    if user is None:
        raise HTTPException(403, "your account has no NEXUS role; ask your administrator")
    token, session = create_session(db, user)
    record(db, org_id=user.org_id, event_type="auth.login", actor=Actor("user", user.email, user.id), detail={"via": "sso"})
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"token": token, "expires_at": session.expires_at}
