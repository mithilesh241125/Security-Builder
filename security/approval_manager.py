"""Human approval lifecycle management.

An approval is bound to one exact ToolRequest by an HMAC-SHA256 fingerprint.
The key lives in the environment, so modifying a stored request directly in
SQLite invalidates the approval. State changes use a conditional UPDATE
(WHERE status = 'PENDING'), which makes decisions single-use and resistant to
replay and concurrent double-approval.

ApprovalManager stores and expires approvals; request_handler.RequestHandler
performs the human decision workflow, revalidation and execution.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, selectinload

from database.db import utcnow
from database.models import Approval, HumanUser, ToolRequest
from security.audit_logger import AuditLogger
from security.state_history import StateHistoryService


def new_approval_id() -> str:
    return f"apr_{uuid.uuid4().hex}"


class ApprovalManager:
    def __init__(
        self,
        hmac_key: str,
        ttl_seconds: int,
        audit: AuditLogger,
        state_history: StateHistoryService | None = None,
    ) -> None:
        if len(hmac_key) < 32:
            raise ValueError("Approval HMAC key must be at least 32 characters")
        self._hmac_key = hmac_key.encode("utf-8")
        self.ttl_seconds = ttl_seconds
        self.audit = audit
        self.state_history = state_history

    def compute_fingerprint(self, request: ToolRequest) -> str:
        """Bind the approval to immutable request facts and reviewed content hashes."""
        payload = {
            "tool_request_id": request.id,
            "agent_id": request.agent_id,
            "task_id": request.task_id,
            "tool_name": request.tool_name,
            "parameters": request.parameters,
            "input_artifact_ids": sorted(set(request.input_artifact_ids)),
            "target_snapshot": sorted(
                (
                    {"artifact_id": item.get("artifact_id"), "sha256": item.get("sha256")}
                    for item in (request.target_snapshot or [])
                ),
                key=lambda item: (item["artifact_id"] or "", item["sha256"] or ""),
            ),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hmac.new(self._hmac_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def create_for_request(self, session: Session, request: ToolRequest) -> Approval:
        now = utcnow()
        approval = Approval(
            id=new_approval_id(),
            tool_request_id=request.id,
            status="PENDING",
            request_fingerprint=self.compute_fingerprint(request),
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
        )
        session.add(approval)
        session.flush()
        return approval

    def fingerprint_matches(self, approval: Approval, request: ToolRequest) -> bool:
        expected = self.compute_fingerprint(request)
        return hmac.compare_digest(expected, approval.request_fingerprint)

    @staticmethod
    def get(session: Session, approval_id: str) -> Approval | None:
        return session.scalar(
            select(Approval)
            .where(Approval.id == approval_id)
            .options(selectinload(Approval.tool_request).selectinload(ToolRequest.agent))
        )

    @staticmethod
    def list_all(session: Session) -> list[Approval]:
        return list(
            session.scalars(
                select(Approval)
                .options(selectinload(Approval.tool_request).selectinload(ToolRequest.agent))
                .order_by(Approval.created_at.desc())
            ).all()
        )

    def expire_overdue(self, session: Session) -> list[Approval]:
        """Mark overdue pending approvals/requests expired. Never executes anything."""
        now = utcnow()
        overdue = list(
            session.scalars(
                select(Approval)
                .where(Approval.status == "PENDING", Approval.expires_at <= now)
                .options(selectinload(Approval.tool_request))
            ).all()
        )
        expired: list[Approval] = []
        for approval in overdue:
            if self.transition(session, approval, "EXPIRED", now=now):
                if self.state_history is not None:
                    self.state_history.record(
                        session,
                        approval.tool_request,
                        to_status="expired",
                        actor_type="system",
                        actor_id="gateway",
                        reason="approval_expiry_sweep",
                        now=now,
                    )
                else:  # pragma: no cover - defensive fallback
                    approval.tool_request.status = "expired"
                approval.tool_request.decided_at = now
                self.audit.log(
                    session,
                    event_type="approval.expired",
                    outcome="EXPIRED",
                    actor_type="system",
                    actor_id="gateway",
                    severity="warning",
                    resource_type="approval",
                    resource_id=approval.id,
                    correlation_id=approval.tool_request_id,
                    request_id=approval.tool_request_id,
                    details={"tool_name": approval.tool_request.tool_name, "reason": "expiry_sweep"},
                )
                expired.append(approval)
        if expired:
            session.commit()
        return expired

    def transition(
        self,
        session: Session,
        approval: Approval,
        new_status: str,
        *,
        actor: HumanUser | None = None,
        note: str | None = None,
        now=None,
    ) -> bool:
        """Atomically move PENDING -> new_status. Returns False if already consumed/changed."""
        timestamp = now or utcnow()
        values: dict[str, Any] = {
            "status": new_status,
            "decided_at": timestamp,
        }
        if actor is not None:
            values["decided_by_user_id"] = actor.id
            values["decided_by_username"] = actor.username
        if note is not None:
            values["decision_note"] = note
        if new_status == "APPROVED":
            values["consumed_at"] = timestamp

        outcome = session.execute(
            update(Approval)
            .where(Approval.id == approval.id, Approval.status == "PENDING")
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if outcome.rowcount != 1:
            return False
        session.refresh(approval)
        return True
