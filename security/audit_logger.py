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
MAX_DEPTH = 4
MAX_DICT_KEYS = 30


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).lower()
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def _sanitize(value: Any, *, depth: int = 0, string_limit: int = MAX_STRING) -> Any:
    """Recursively redact sensitive keys and bound the size/shape of values.

    Nested dictionaries and lists are preserved structurally so audit readers
    can still see the shape of parameter metadata, while every nested sensitive
    key is replaced with ``[redacted]`` and depth/length/size limits stop
    unbounded input from being persisted.
    """
    if isinstance(value, str):
        return value[:string_limit]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if depth >= MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, dict):
        safe: dict[str, Any] = {}
        for key, item in list(value.items())[:MAX_DICT_KEYS]:
            safe_key = str(key)[:60]
            if _is_sensitive_key(safe_key):
                safe[safe_key] = "[redacted]"
            else:
                item_limit = MAX_LIST_STRING if depth > 0 else MAX_STRING
                safe[safe_key] = _sanitize(item, depth=depth + 1, string_limit=item_limit)
        return safe
    if isinstance(value, (list, tuple)):
        item_limit = MAX_LIST_STRING if depth > 0 else MAX_STRING
        return [_sanitize(item, depth=depth + 1, string_limit=item_limit) for item in list(value)[:MAX_LIST]]
    return "[structured]"


def _safe_details(details: dict[str, Any] | None) -> dict[str, Any]:
    sanitized = _sanitize(details or {}, depth=0)
    return sanitized if isinstance(sanitized, dict) else {}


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
