"""Append-only security audit logging.

Callers pass identifiers and security facts, never artifact bodies, email
bodies, credentials or approval notes. A defensive filter still removes
commonly sensitive keys and truncates long strings.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import AuditLog

SENSITIVE_KEY_PARTS = ("password", "secret", "token", "api_key", "content", "body", "note", "code", "authorization")


def _safe_details(details: dict[str, Any] | None) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in (details or {}).items():
        lowered = str(key).lower()
        if any(part in lowered for part in SENSITIVE_KEY_PARTS):
            safe[str(key)[:60]] = "[redacted]"
        elif isinstance(value, (str, int, float, bool)) or value is None:
            safe[str(key)[:60]] = value[:200] if isinstance(value, str) else value
        elif isinstance(value, (list, tuple)):
            safe[str(key)[:60]] = [
                item[:100] if isinstance(item, str) else item
                for item in list(value)[:20]
                if isinstance(item, (str, int, float, bool))
            ]
        else:
            safe[str(key)[:60]] = "[structured]"
    return safe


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
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            timestamp=utcnow(),
            event_type=event_type,
            outcome=outcome,
            severity=severity,
            actor_type=actor_type,
            actor_id=actor_id,
            resource_type=resource_type,
            resource_id=resource_id,
            correlation_id=correlation_id,
            details=_safe_details(details),
        )
        session.add(entry)
        return entry
