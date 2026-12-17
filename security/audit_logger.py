"""Append-only security audit logging.

Callers pass identifiers and security facts, never artifact bodies, email
bodies, credentials or approval notes. A defensive filter still removes
commonly sensitive keys and truncates long strings. Nested parameter metadata
is recursively redacted so a caller cannot accidentally persist a secret.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import AuditLog

SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "bearer",
    "content",
    "body",
    "note",
    "code",
)

MAX_STRING = 200
MAX_LIST = 20
MAX_LIST_STRING = 100


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def _safe_details(details: dict[str, Any] | None) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in (details or {}).items():
        if _is_sensitive_key(key):
            safe[str(key)[:60]] = "[redacted]"
        elif isinstance(value, str):
            safe[str(key)[:60]] = value[:MAX_STRING]
        elif isinstance(value, (int, float, bool)) or value is None:
            safe[str(key)[:60]] = value
        elif isinstance(value, (list, tuple)):
            safe[str(key)[:60]] = [
                item[:MAX_LIST_STRING] if isinstance(item, str) else item
                for item in list(value)[:MAX_LIST]
                if isinstance(item, (str, int, float, bool))
            ]
        elif isinstance(value, dict):
            # Nested structures are opaque: keeping them could persist content
            # under an innocuous key that the redaction list does not know about.
            safe[str(key)[:60]] = "[structured]"
        else:
            safe[str(key)[:60]] = "[structured]"
    return safe


def _safe_id_list(values: list[str] | tuple[str, ...] | None) -> list[str]:
    return [str(item)[:80] for item in list(values or [])[:40]]


class AuditLogger:
    def log(
        self,
        session: Session,
        *,
        event_type: str,
        outcome: str,
        actor_type: str,
        actor_id: str,
        severity: str = "info",
        resource_type: str | None = None,
        resource_id: str | None = None,
        correlation_id: str | None = None,
        request_id: str | None = None,
        client_ip: str | None = None,
        artifact_ids: list[str] | tuple[str, ...] | None = None,
        provenance_refs: list[str] | tuple[str, ...] | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            timestamp=utcnow(),
            event_type=event_type[:80],
            outcome=outcome[:30],
            severity=severity[:20],
            actor_type=actor_type[:30],
            actor_id=str(actor_id)[:80],
            resource_type=resource_type[:40] if resource_type else None,
            resource_id=str(resource_id)[:80] if resource_id else None,
            correlation_id=str(correlation_id)[:80] if correlation_id else None,
            request_id=str(request_id)[:80] if request_id else None,
            client_ip=str(client_ip)[:64] if client_ip else None,
            provenance_refs=_safe_id_list(provenance_refs),
            artifact_ids=_safe_id_list(artifact_ids),
            details=_safe_details(details),
        )
        session.add(entry)
        return entry
