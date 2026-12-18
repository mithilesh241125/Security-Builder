"""Authentication and authorization dependencies.

Two separate authentication paths exist:

* AI agents and the trusted source adapter use per-identity Bearer API keys.
  Only the SHA-256 hash of a key is stored in SQLite.
* Humans use a username/password login that creates an opaque, HttpOnly,
  SameSite=Strict session cookie plus a per-session CSRF token.

Agent identity is always taken from the credential lookup, never from a
request body, query parameter or agent-supplied header.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import Agent, HumanSession, HumanUser
from gatekeeper.config import Settings

logger = logging.getLogger("bouncer.auth")

SESSION_COOKIE_NAME = "bouncer_session"
# Non-secret presence hint readable by the dashboard JS. It never authenticates
# anything; it only lets the SPA skip probing /auth/me while signed out.
SESSION_HINT_COOKIE_NAME = "bouncer_session_hint"
PBKDF2_PREFIX = "pbkdf2_sha256"

HUMAN_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "admin": frozenset({"dashboard:read", "approvals:decide", "agents:manage", "audit:read"}),
    "reviewer": frozenset({"dashboard:read", "approvals:decide", "audit:read"}),
    "viewer": frozenset({"dashboard:read", "audit:read"}),
}

bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Hashing helpers
# ---------------------------------------------------------------------------

def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_password(password: str, iterations: int = 600_000) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "$".join(
        (
            PBKDF2_PREFIX,
            str(iterations),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        prefix, iterations_raw, salt_b64, digest_b64 = encoded.split("$")
        if prefix != PBKDF2_PREFIX:
            return False
        iterations = int(iterations_raw)
        if iterations < 1_000 or iterations > 10_000_000:
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# Performs the same PBKDF2 work for unknown/inactive users so login timing does
# not reveal whether an account exists. The value itself is never accepted.
_DUMMY_PASSWORD_HASH = hash_password("dummy-password-for-timing-only", 120_000)


# ---------------------------------------------------------------------------
# Seeding from environment configuration
# ---------------------------------------------------------------------------

def seed_identities(session: Session, settings: Settings) -> None:
    """Create/update agent identities and create initial dashboard users."""
    agent_definitions = [
        {
            "id": "assistant_1",
            "name": "Atlas - Inbox Research Assistant",
            "role": "ai_assistant",
            "identity_type": "ai_agent",
            "clearance": "internal",
            "api_key": settings.assistant_1_key,
            "permissions": [
                "ingest:external",
                "artifacts:read",
                "artifacts:create",
                "tools:read_email",
                "tools:search_documents",
            ],
        },
        {
            "id": "assistant_2",
            "name": "Nova - Operations Assistant",
            "role": "ai_assistant",
            "identity_type": "ai_agent",
            "clearance": "restricted",
            "api_key": settings.assistant_2_key,
            "permissions": [
                "ingest:external",
                "artifacts:read",
                "artifacts:create",
                "tools:read_email",
                "tools:search_documents",
                "tools:send_email",
                "tools:delete_file",
                "tools:update_customer_record",
            ],
        },
        {
            "id": "assistant_3",
            "name": "Pico - Public Research Assistant",
            "role": "ai_assistant",
            "identity_type": "ai_agent",
            "clearance": "public",
            "api_key": settings.assistant_3_key,
            "permissions": [
                "artifacts:read",
                "artifacts:create",
                "tools:search_documents",
            ],
        },
        {
            "id": "internal_adapter",
            "name": "Verified Internal Source Adapter",
            "role": "source_adapter",
            "identity_type": "source_adapter",
            "clearance": "restricted",
            "api_key": settings.internal_adapter_key,
            "permissions": ["ingest:internal", "artifacts:read"],
        },
    ]

    for definition in agent_definitions:
        agent = session.get(Agent, definition["id"])
        values = {
            "name": definition["name"],
            "role": definition["role"],
            "identity_type": definition["identity_type"],
            "clearance": definition["clearance"],
            "api_key_hash": hash_token(definition["api_key"]),
            "permissions": list(definition["permissions"]),
        }
        if agent is None:
            session.add(Agent(id=definition["id"], is_active=True, **values))
        else:
            # Keep admin-controlled is_active; synchronize credentials and RBAC.
            for key, value in values.items():
                setattr(agent, key, value)

    human_definitions = [
        ("admin", settings.admin_username, settings.admin_password, "Security Administrator"),
        ("reviewer", settings.reviewer_username, settings.reviewer_password, "Approval Reviewer"),
        ("viewer", settings.viewer_username, settings.viewer_password, "Read-only Auditor"),
    ]
    for role, username, password, display_name in human_definitions:
        existing = session.scalar(select(HumanUser).where(HumanUser.username == username))
        if existing is None:
            session.add(
                HumanUser(
                    username=username,
                    display_name=display_name,
                    password_hash=hash_password(password, settings.password_iterations),
                    role=role,
                    is_active=True,
                )
            )
            continue
        # Credential rotation: if the configured password no longer verifies,
        # replace the hash and revoke that user's live sessions. The old
        # password cannot be recovered from the stored hash.
        if not verify_password(password, existing.password_hash):
            existing.password_hash = hash_password(password, settings.password_iterations)
            existing.display_name = display_name
            existing.role = role
            session.execute(
                update(HumanSession)
                .where(HumanSession.user_id == existing.id, HumanSession.revoked_at.is_(None))
                .values(revoked_at=utcnow())
            )
            logger.warning("Rotated dashboard credential for user %s and revoked its sessions", username)
    session.commit()


def cleanup_sessions(session: Session, retention_days: int) -> int:
    """Revoke expired sessions and purge old revoked rows.

    Only security metadata is deleted; audit events are append-only and are not
    touched. Returns the number of rows removed.
    """
    now = utcnow()
    session.execute(
        update(HumanSession)
        .where(HumanSession.expires_at <= now, HumanSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    cutoff = now - timedelta(days=retention_days)
    stale = list(
        session.scalars(
            select(HumanSession).where(
                HumanSession.revoked_at.is_not(None),
                HumanSession.revoked_at <= cutoff,
            )
        ).all()
    )
    for record in stale:
        session.delete(record)
    session.commit()
    return len(stale)


# ---------------------------------------------------------------------------
# Database dependency
# ---------------------------------------------------------------------------

def get_db(request: Request):
    session = request.app.state.db.SessionLocal()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Agent authentication
# ---------------------------------------------------------------------------

def get_current_agent(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: Session = Depends(get_db),
) -> Agent:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Agent authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    key_hash = hash_token(credentials.credentials)
    agent = session.scalar(select(Agent).where(Agent.api_key_hash == key_hash))
    if agent is None:
        logger.warning("Rejected unknown agent credential")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not agent.is_active:
        logger.warning("Rejected disabled agent: %s", agent.id)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent identity is disabled")
    throttle = request.app.state.settings.agent_last_seen_throttle_seconds
    now = utcnow()
    if (
        agent.last_seen_at is None
        or throttle <= 0
        or (now - agent.last_seen_at).total_seconds() >= throttle
    ):
        agent.last_seen_at = now
        session.commit()
    return agent


# ---------------------------------------------------------------------------
# Human session authentication
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthenticatedHuman:
    user: HumanUser
    session: HumanSession


def permissions_for_human(user: HumanUser) -> frozenset[str]:
    return HUMAN_ROLE_PERMISSIONS.get(user.role, frozenset())


def create_human_session(session: Session, user: HumanUser, ttl_seconds: int) -> tuple[str, str, datetime]:
    raw_token = secrets.token_urlsafe(48)
    csrf_token = secrets.token_urlsafe(32)
    now = utcnow()
    expires_at = now + timedelta(seconds=ttl_seconds)
    session.add(
        HumanSession(
            token_hash=hash_token(raw_token),
            user_id=user.id,
            csrf_token=csrf_token,
            created_at=now,
            expires_at=expires_at,
        )
    )
    user.last_login_at = now
    return raw_token, csrf_token, expires_at


def authenticate_human(session: Session, username: str, password: str) -> HumanUser | None:
    user = session.scalar(select(HumanUser).where(HumanUser.username == username))
    if user is None:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        return None
    if not user.is_active:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def get_current_human(
    request: Request,
    session: Session = Depends(get_db),
) -> AuthenticatedHuman:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Dashboard login required")
    record = session.get(HumanSession, hash_token(raw_token))
    now = utcnow()
    if record is None or record.revoked_at is not None or record.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session is invalid or expired")
    user = session.get(HumanUser, record.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session is invalid or expired")
    return AuthenticatedHuman(user=user, session=record)


def require_human_permission(permission: str, *, csrf: bool = False) -> Callable:
    """Dependency factory for RBAC and optional CSRF validation on human routes."""

    def dependency(
        request: Request,
        human: AuthenticatedHuman = Depends(get_current_human),
    ) -> AuthenticatedHuman:
        if permission not in permissions_for_human(human.user):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient dashboard permission")
        if csrf:
            supplied = request.headers.get("X-CSRF-Token", "")
            if not supplied or not secrets.compare_digest(supplied, human.session.csrf_token):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed")
        return human

    return dependency
