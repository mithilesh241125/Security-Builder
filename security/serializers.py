"""Consistent JSON serializers for API and dashboard responses."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import (
    Agent,
    Approval,
    Artifact,
    AuditLog,
    HumanUser,
    ProvenanceSource,
    ToolRequest,
)
from gatekeeper.agent_auth import permissions_for_human
from security.provenance import ProvenanceService
from security.taint_tracker import sha256_text


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat(timespec="seconds") + "Z"


def validation_error_payload(errors: Iterable[dict[str, Any]], message: str) -> dict[str, Any]:
    """Build a 422 payload without ever echoing rejected input values."""
    return {
        "message": message,
        "errors": [
            {
                "loc": list(error.get("loc", [])),
                "msg": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in errors
        ],
    }


def agent_summary(agent: Agent) -> dict[str, Any]:
    return {
        "id": agent.id,
        "name": agent.name,
        "role": agent.role,
        "identity_type": agent.identity_type,
        "clearance": agent.clearance,
        "permissions": list(agent.permissions),
        "is_active": agent.is_active,
        "created_at": iso(agent.created_at),
        "last_seen_at": iso(agent.last_seen_at),
    }


def human_summary(user: HumanUser) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "permissions": sorted(permissions_for_human(user)),
        "last_login_at": iso(user.last_login_at),
    }


def provenance_summary(source: ProvenanceSource | None) -> dict[str, Any] | None:
    if source is None:
        return None
    return {
        "id": source.id,
        "source_type": source.source_type,
        "classification": source.classification,
        "verified": source.verified,
        "origin_agent_id": source.origin_agent_id,
        "source_identifier": source.source_identifier,
        "captured_at": iso(source.captured_at),
        "details": source.details,
    }


def artifact_summary(artifact: Artifact) -> dict[str, Any]:
    return {
        "id": artifact.id,
        "artifact_type": artifact.artifact_type,
        "title": artifact.title,
        "classification": artifact.classification,
        "contains_untrusted": artifact.contains_untrusted,
        "confirmed_malicious": artifact.confirmed_malicious,
        "contains_confirmed_malicious": artifact.contains_confirmed_malicious,
        "sensitivity": artifact.sensitivity,
        "source_type": artifact.source_type,
        "created_by_agent_id": artifact.created_by_agent_id,
        "provenance_source_id": artifact.provenance_source_id,
        "content_sha256": artifact.content_sha256,
        "created_at": iso(artifact.created_at),
        "metadata": artifact.extra_data,
    }


def artifact_brief(artifact: Artifact) -> dict[str, Any]:
    return {
        "id": artifact.id,
        "title": artifact.title,
        "classification": artifact.classification,
        "contains_untrusted": artifact.contains_untrusted,
        "sensitivity": artifact.sensitivity,
    }


def _artifact_briefs(session: Session, artifact_ids: list[str]) -> list[dict[str, Any]]:
    """Fetch many artifact briefs in one query, preserving the requested order."""
    if not artifact_ids:
        return []
    rows = session.scalars(select(Artifact).where(Artifact.id.in_(artifact_ids))).all()
    by_id = {row.id: row for row in rows}
    return [artifact_brief(by_id[item]) for item in artifact_ids if item in by_id]


def artifact_detail(session: Session, artifact: Artifact) -> dict[str, Any]:
    data = artifact_summary(artifact)
    data["content"] = artifact.content
    data["integrity_ok"] = sha256_text(artifact.content) == artifact.content_sha256
    source = artifact.provenance_source
    if source is None and artifact.provenance_source_id is not None:
        source = session.get(ProvenanceSource, artifact.provenance_source_id)
    data["provenance_source"] = provenance_summary(source)
    if artifact.provenance_source_id is None:
        data["provenance_source"] = None

    parent_ids = ProvenanceService.parent_ids(session, artifact.id)
    child_ids = ProvenanceService.child_ids(session, artifact.id)
    data["input_artifact_ids"] = parent_ids
    data["output_artifact_ids"] = child_ids
    data["parents"] = _artifact_briefs(session, parent_ids)
    data["children"] = _artifact_briefs(session, child_ids)
    return data


def approval_summary(approval: Approval) -> dict[str, Any]:
    return {
        "id": approval.id,
        "tool_request_id": approval.tool_request_id,
        "status": approval.status,
        "created_at": iso(approval.created_at),
        "expires_at": iso(approval.expires_at),
        "decided_by_user_id": approval.decided_by_user_id,
        "decided_by_username": approval.decided_by_username,
        "decided_at": iso(approval.decided_at),
        "consumed_at": iso(approval.consumed_at),
        "note": approval.decision_note,
    }


def request_summaries(
    session: Session,
    requests: list[ToolRequest],
    *,
    include_result: bool = True,
    include_approval: bool = True,
) -> list[dict[str, Any]]:
    """Serialize many requests without per-row artifact/approval/agent queries.

    The dashboard used to call ``request_summary`` in a loop, producing an
    N+1 query pattern. This helper performs a fixed number of batched queries.
    """
    items = list(requests)
    if not items:
        return []

    artifact_ids = list(dict.fromkeys(item for request in items for item in request.input_artifact_ids))
    artifacts_by_id: dict[str, Artifact] = {}
    if artifact_ids:
        artifacts_by_id = {
            row.id: row
            for row in session.scalars(select(Artifact).where(Artifact.id.in_(artifact_ids))).all()
        }

    agent_ids = list({request.agent_id for request in items})
    agents_by_id: dict[str, Agent] = {}
    if agent_ids:
        agents_by_id = {
            row.id: row for row in session.scalars(select(Agent).where(Agent.id.in_(agent_ids))).all()
        }

    approvals_by_request: dict[str, Approval] = {}
    if include_approval:
        request_ids = [request.id for request in items]
        for approval in session.scalars(
            select(Approval).where(Approval.tool_request_id.in_(request_ids))
        ).all():
            approvals_by_request[approval.tool_request_id] = approval

    summaries: list[dict[str, Any]] = []
    for request in items:
        artifacts = [
            artifacts_by_id[item] for item in request.input_artifact_ids if item in artifacts_by_id
        ]
        agent = agents_by_id.get(request.agent_id)
        approval = approvals_by_request.get(request.id)
        summaries.append(
            {
                "id": request.id,
                "agent_id": request.agent_id,
                "agent_name": agent.name if agent is not None else None,
                "task_id": request.task_id,
                "tool_name": request.tool_name,
                "parameters": request.parameters,
                "input_artifact_ids": list(request.input_artifact_ids),
                "input_artifacts": [artifact_brief(item) for item in artifacts],
                "target_snapshot": list(request.target_snapshot or []),
                "destination": {"type": request.destination_type, "target": request.destination},
                "decision": request.policy_decision,
                "status": request.status,
                "reasons": list(request.reasons),
                "risk_flags": list(request.risk_flags),
                "result": request.result if include_result else None,
                "created_at": iso(request.created_at),
                "decided_at": iso(request.decided_at),
                "executed_at": iso(request.executed_at),
                "approval": approval_summary(approval) if approval is not None else None,
            }
        )
    return summaries


def request_summary(
    session: Session,
    request: ToolRequest,
    *,
    include_result: bool = True,
    include_approval: bool = True,
) -> dict[str, Any]:
    return request_summaries(
        session,
        [request],
        include_result=include_result,
        include_approval=include_approval,
    )[0]


def audit_summary(entry: AuditLog) -> dict[str, Any]:
    return {
        "id": entry.id,
        "timestamp": iso(entry.timestamp),
        "event_type": entry.event_type,
        "outcome": entry.outcome,
        "severity": entry.severity,
        "actor_type": entry.actor_type,
        "actor_id": entry.actor_id,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "correlation_id": entry.correlation_id,
        "request_id": getattr(entry, "request_id", None),
        "client_ip": getattr(entry, "client_ip", None),
        "artifact_ids": list(getattr(entry, "artifact_ids", None) or []),
        "provenance_refs": list(getattr(entry, "provenance_refs", None) or []),
        "details": entry.details,
    }
