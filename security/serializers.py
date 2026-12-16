"""Consistent JSON serializers for API and dashboard responses."""
from __future__ import annotations

from datetime import datetime
from typing import Any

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
    parents = [session.get(Artifact, parent_id) for parent_id in parent_ids]
    children = [session.get(Artifact, child_id) for child_id in child_ids]
    data["input_artifact_ids"] = parent_ids
    data["output_artifact_ids"] = child_ids
    data["parents"] = [artifact_brief(item) for item in parents if item is not None]
    data["children"] = [artifact_brief(item) for item in children if item is not None]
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


def request_summary(
    session: Session,
    request: ToolRequest,
    *,
    include_result: bool = True,
    include_approval: bool = True,
) -> dict[str, Any]:
    artifacts, _ = ProvenanceService.load_artifacts(session, list(request.input_artifact_ids))
    approval = None
    if include_approval:
        approval = request.approval
        if approval is None:
            approval = session.query(Approval).filter(Approval.tool_request_id == request.id).one_or_none()
    return {
        "id": request.id,
        "agent_id": request.agent_id,
        "agent_name": request.agent.name if request.agent is not None else None,
        "tool_name": request.tool_name,
        "parameters": request.parameters,
        "input_artifact_ids": list(request.input_artifact_ids),
        "input_artifacts": [artifact_brief(item) for item in artifacts],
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
        "details": entry.details,
    }
