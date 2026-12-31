"""
Authentication and authorization.

Four kinds of caller, all sent as `Authorization: Bearer <credential>`:

  agent    a per-agent API key; may call tools and read its own history
  user     a signed-in human (password session, or an OIDC access token)
  service  the optional NEXUS_ADMIN_API_KEY, for automation and first setup

Only a signed-in human can decide an approval. The service key cannot, because
a shared secret says nothing about who made the decision.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import timedelta
from fnmatch import fnmatchcase
from functools import lru_cache

import httpx
import jwt
from fastapi import Depends, Header, HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..audit.logger import Actor
from ..config import get_settings
from ..db.models import Agent, AgentCredential, Organization, Role, User, UserSession
from ..db.session import db_session
from ..policy.limiter import get_limiter
from ..util import sha256_hex, utcnow

logger = logging.getLogger("nexus.auth")

API_KEY_PREFIX = "nexus_"
SESSION_PREFIX = "nexus_sess_"
DEFAULT_ORG_SLUG = "default"

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {"*"},
    "org_admin": {
        "agents:read", "agents:manage", "policies:read", "policies:manage", "servers:read", "servers:manage",
        "executions:read", "approvals:read", "approvals:decide", "audit:read", "audit:export", "security:analyze",
        "users:manage", "playground:use",
    },
    "security_analyst": {
        "agents:read", "policies:read", "servers:read", "executions:read", "approvals:read", "audit:read",
        "audit:export", "security:analyze",
    },
    "approver": {"agents:read", "policies:read", "servers:read", "executions:read", "approvals:read", "approvals:decide"},
}


@dataclass(frozen=True)
class Principal:
    kind: str  # agent | user | service
    id: str | None
    name: str
    org_id: str
    role: str
    credential_id: str | None = None
    scopes: tuple[str, ...] = field(default_factory=tuple)

    def can(self, permission: str) -> bool:
        if self.kind == "agent":
            return False
        if self.kind == "service" and permission == "approvals:decide":
            return False
        granted = ROLE_PERMISSIONS.get(self.role, set())
        return "*" in granted or permission in granted

    @property
    def permissions(self) -> list[str]:
        known = set().union(*(p for r, p in ROLE_PERMISSIONS.items() if r != "super_admin")) | {"orgs:manage"}
        return sorted(p for p in known if self.can(p))

    @property
    def actor(self) -> Actor:
        return Actor(self.kind, self.name, self.id)

    def in_scope(self, server: str, tool: str) -> bool:
        return not self.scopes or any(fnmatchcase(f"{server}.{tool}", s) for s in self.scopes)


# ------------------------------------------------------------ passwords --
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT).hex()}"


@lru_cache
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(16))


def verify_password(password: str, stored: str | None) -> bool:
    # Always do the work, so a missing account takes as long as a wrong password.
    _, salt, digest = (stored or _dummy_hash()).split("$")
    actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **_SCRYPT).hex()
    return hmac.compare_digest(actual, digest) and stored is not None


def refuse_limited() -> None:
    """The limiter also refuses when its backend is down; do not blame the person for that."""
    if not get_limiter().ping():
        raise HTTPException(503, "sign-in is unavailable: the rate limiter cannot be reached")
    raise HTTPException(429, "too many sign-in attempts; try again in a few minutes")


# ----------------------------------------------------------- credentials --
def issue_agent_key(
    db: Session, agent: Agent, *, label: str = "", scopes: list[str] | None = None, expires_in_days: int | None = None
) -> tuple[AgentCredential, str]:
    """Create a credential. The plaintext is returned once and never stored."""
    plaintext = API_KEY_PREFIX + secrets.token_urlsafe(32)
    credential = AgentCredential(
        agent_id=agent.id,
        label=label,
        key_prefix=plaintext[:14],
        key_hash=sha256_hex(plaintext),
        scopes=scopes or [],
        expires_at=utcnow() + timedelta(days=expires_in_days) if expires_in_days else None,
    )
    db.add(credential)
    db.flush()
    return credential, plaintext


def create_session(db: Session, user: User) -> tuple[str, UserSession]:
    token = SESSION_PREFIX + secrets.token_urlsafe(32)
    session = UserSession(
        user_id=user.id,
        token_hash=sha256_hex(token),
        expires_at=utcnow() + timedelta(seconds=get_settings().session_ttl_seconds),
    )
    db.add(session)
    db.flush()
    return token, session


def revoke_sessions(db: Session, user_id: str) -> None:
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )


def _user_principal(user: User, credential_id: str | None = None) -> Principal:
    return Principal("user", user.id, user.email, user.org_id, Role(user.role).value, credential_id)


def resolve_agent(db: Session, token: str) -> Principal | None:
    row = db.execute(
        select(AgentCredential, Agent).join(Agent).where(AgentCredential.key_hash == sha256_hex(token))
    ).first()
    if row is None:
        return None
    credential, agent = row
    now = utcnow()
    if not agent.active or credential.revoked_at or (credential.expires_at and credential.expires_at <= now):
        return None
    if credential.last_used_at is None or now - credential.last_used_at > timedelta(minutes=1):
        db.execute(update(AgentCredential).where(AgentCredential.id == credential.id).values(last_used_at=now))
        db.commit()
    return Principal("agent", agent.id, agent.name, agent.org_id, agent.role, credential.id, tuple(credential.scopes or ()))


def _resolve_session(db: Session, token: str) -> Principal | None:
    row = db.execute(
        select(UserSession, User).join(User).where(UserSession.token_hash == sha256_hex(token))
    ).first()
    if row is None:
        return None
    session, user = row
    if not user.active or session.revoked_at or session.expires_at <= utcnow():
        return None
    return _user_principal(user, session.id)


@lru_cache
def _jwks(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True, timeout=5)


@lru_cache(maxsize=4)
def _discover(issuer: str, url: str, _hour: int) -> dict:
    r = httpx.get(url, timeout=5)
    r.raise_for_status()
    found = r.json()
    if found.get("issuer") != issuer or not all(found.get(k) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
        raise ValueError("the discovery document does not describe the configured issuer")
    return found


def discover_provider() -> dict:
    """The provider's published endpoints, refreshed hourly. Raises httpx.HTTPError or ValueError."""
    s = get_settings()
    url = s.oidc_discovery_url or s.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
    return _discover(s.oidc_issuer, url, int(time.time() // 3600))


def decode_provider_token(token: str, *, audience: str) -> dict:
    """Verify signature, issuer, audience and expiry. Raises jwt.PyJWTError, httpx.HTTPError or ValueError."""
    s = get_settings()
    url = s.oidc_jwks_url or discover_provider()["jwks_uri"]
    return jwt.decode(
        token,
        _jwks(url).get_signing_key_from_jwt(token).key,
        algorithms=["RS256", "RS384", "RS512", "ES256", "ES384"],
        audience=audience,
        issuer=s.oidc_issuer,
        options={"require": ["exp", "iss", "aud", "sub"]},
    )


def _claim(claims: dict, path: str):
    """`nexus_role`, or a dotted path such as `realm_access.roles`."""
    value = claims
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def user_from_claims(db: Session, claims: dict) -> User | None:
    """Find or create the person described by verified claims. The identity provider is authoritative."""
    s = get_settings()
    given = _claim(claims, s.oidc_role_claim)
    names = given if isinstance(given, list) else [given]
    role = next((r for r in Role if r.value in names), None)  # the most powerful one listed
    email, slug = claims.get("email"), _claim(claims, s.oidc_org_claim) or DEFAULT_ORG_SLUG
    # An address the provider has not verified could belong to anyone.
    if role is None or not isinstance(email, str) or not email or claims.get("email_verified") is False:
        return None
    org = db.scalar(select(Organization).where(Organization.slug == slug)) if isinstance(slug, str) else None
    if org is None:
        return None
    subject = f"{s.oidc_issuer}|{claims['sub']}"
    user = db.scalar(select(User).where(User.oidc_subject == subject))
    if user is None:
        # Never attach to an existing account just because the email matches.
        if db.scalar(select(User.id).where(User.email == email.lower())):
            logger.warning("sign-in refused: the email already belongs to another account")
            return None
        user = User(org_id=org.id, email=email.lower(), name=claims.get("name") or "", role=role, oidc_subject=subject)
        db.add(user)
        db.commit()
    elif user.role != role or user.org_id != org.id:
        user.role, user.org_id = role, org.id
        revoke_sessions(db, user.id)
        db.commit()
    return user if user.active else None


def _resolve_oidc(db: Session, token: str) -> Principal | None:
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_audience) or token.count(".") != 2:
        return None
    try:
        claims = decode_provider_token(token, audience=s.oidc_audience)
    except (jwt.PyJWTError, httpx.HTTPError, ValueError) as exc:
        logger.warning("rejected OIDC token: %s", type(exc).__name__)
        return None
    user = user_from_claims(db, claims)
    return _user_principal(user) if user else None


def bearer_token(authorization: str | None) -> str | None:
    scheme, _, token = (authorization or "").partition(" ")
    return token.strip() or None if scheme.lower() == "bearer" else None


def resolve_principal(db: Session, token: str | None) -> Principal | None:
    if not token:
        return None
    admin_key = get_settings().admin_api_key
    if admin_key and hmac.compare_digest(token.encode(), admin_key.encode()):
        org = db.scalar(select(Organization).where(Organization.slug == DEFAULT_ORG_SLUG))
        return Principal("service", None, "service-key", org.id, "super_admin") if org else None
    if token.startswith(SESSION_PREFIX):
        return _resolve_session(db, token)
    if token.startswith(API_KEY_PREFIX):
        return resolve_agent(db, token)
    return _resolve_oidc(db, token)


# ---------------------------------------------------- FastAPI dependencies --
def current_principal(
    authorization: str | None = Header(default=None), x_nexus_org: str | None = Header(default=None)
) -> Principal:
    # Its own short session: a request-scoped one would keep a pooled connection
    # checked out during upstream calls and for as long as an event stream is open.
    with db_session() as db:
        return _authenticate(db, authorization, x_nexus_org)


def _authenticate(db: Session, authorization: str | None, x_nexus_org: str | None) -> Principal:
    principal = resolve_principal(db, bearer_token(authorization))
    if principal is None:
        raise HTTPException(401, "missing or invalid credentials", headers={"WWW-Authenticate": "Bearer"})
    if x_nexus_org:
        # Only platform administrators may act on another organization.
        if principal.role != "super_admin" or principal.kind == "agent":
            raise HTTPException(403, "only a super admin can select an organization")
        org = db.scalar(select(Organization).where(Organization.slug == x_nexus_org))
        if org is None:
            raise HTTPException(404, "organization not found")
        principal = Principal(
            principal.kind, principal.id, principal.name, org.id, principal.role, principal.credential_id
        )
    return principal


def require(permission: str):
    def dependency(principal: Principal = Depends(current_principal)) -> Principal:
        if not principal.can(permission):
            raise HTTPException(403, f"this action needs the '{permission}' permission")
        return principal

    return dependency


def require_agent(principal: Principal = Depends(current_principal)) -> Principal:
    if principal.kind != "agent":
        raise HTTPException(403, "this endpoint is for agent API keys")
    return principal
