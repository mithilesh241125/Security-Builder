"""Append-only, HMAC-protected history for ToolRequest state changes.

``tool_requests.status`` is legitimately mutable (authorized -> executed), so
the row itself cannot be append-only. Instead every transition is written to
``tool_request_state_transitions``, which is protected by SQLite
UPDATE/DELETE triggers. Each row additionally carries an HMAC-SHA256 so a
database-level attacker cannot silently rewrite or truncate history without
the application key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import ToolRequest, ToolRequestStateTransition


class StateHistoryService:
    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 32:
            raise ValueError("State history HMAC key must be at least 32 characters")
        self._key = hmac.new(
            hmac_key.encode("utf-8"), b"tool-request-state-history", hashlib.sha256
        ).digest()

    @staticmethod
    def _canonical(
        *,
        tool_request_id: str,
        from_status: str,
        to_status: str,
        reason: str | None,
        actor_type: str,
        actor_id: str,
        occurred_at,
        details: dict[str, Any],
    ) -> str:
        payload = {
            "tool_request_id": tool_request_id,
            "from_status": from_status,
            "to_status": to_status,
            "reason": reason,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "occurred_at": occurred_at.isoformat() if occurred_at else None,
            "details": details,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)

    def compute(
        self,
        *,
        tool_request_id: str,
        from_status: str,
        to_status: str,
        reason: str | None,
        actor_type: str,
        actor_id: str,
        occurred_at,
        details: dict[str, Any],
    ) -> str:
        canonical = self._canonical(
            tool_request_id=tool_request_id,
            from_status=from_status,
            to_status=to_status,
            reason=reason,
            actor_type=actor_type,
            actor_id=actor_id,
            occurred_at=occurred_at,
            details=details,
        )
        return hmac.new(self._key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def record(
        self,
        session: Session,
        request: ToolRequest,
        *,
        to_status: str,
        actor_type: str,
        actor_id: str,
        reason: str | None = None,
        details: dict[str, Any] | None = None,
        now=None,
    ) -> ToolRequestStateTransition:
        """Persist one transition and update the denormalized current status."""
        occurred_at = now or utcnow()
        from_status = request.status
        safe_details = details or {}
        entry = ToolRequestStateTransition(
            tool_request_id=request.id,
            from_status=from_status[:30],
            to_status=to_status[:30],
            reason=(reason[:120] if reason else None),
            actor_type=actor_type[:30],
            actor_id=str(actor_id)[:80],
            occurred_at=occurred_at,
            details=safe_details,
            integrity=self.compute(
                tool_request_id=request.id,
                from_status=from_status[:30],
                to_status=to_status[:30],
                reason=(reason[:120] if reason else None),
                actor_type=actor_type[:30],
                actor_id=str(actor_id)[:80],
                occurred_at=occurred_at,
                details=safe_details,
            ),
        )
        session.add(entry)
        request.status = to_status
        return entry

    def rows(self, session: Session, tool_request_id: str) -> list[ToolRequestStateTransition]:
        return list(
            session.scalars(
                select(ToolRequestStateTransition)
                .where(ToolRequestStateTransition.tool_request_id == tool_request_id)
                .order_by(ToolRequestStateTransition.id)
            ).all()
        )

    def verify(self, row: ToolRequestStateTransition) -> bool:
        expected = self.compute(
            tool_request_id=row.tool_request_id,
            from_status=row.from_status,
            to_status=row.to_status,
            reason=row.reason,
            actor_type=row.actor_type,
            actor_id=row.actor_id,
            occurred_at=row.occurred_at,
            details=row.details,
        )
        return hmac.compare_digest(expected, row.integrity or "")

    def verify_chain(self, session: Session, tool_request_id: str) -> tuple[bool, list[str]]:
        """Return (ok, problems) and check both HMACs and status continuity."""
        problems: list[str] = []
        rows = self.rows(session, tool_request_id)
        if not rows:
            return False, ["history_missing"]
        previous: str | None = None
        for row in rows:
            if not self.verify(row):
                problems.append(f"hmac_mismatch:{row.id}")
            if previous is not None and row.from_status != previous:
                problems.append(f"status_gap:{row.id}")
            previous = row.to_status
        return not problems, problems
