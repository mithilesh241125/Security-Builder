"""SQLAlchemy ORM models.

The database is the system of record for identities, provenance, tool
requests, approvals and audit events. Artifact/provenance/audit tables are
append-only: SQLite triggers installed by database.db reject UPDATE/DELETE.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from database.db import utcnow


class Base(DeclarativeBase):
    pass


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(40), nullable=False)
    identity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    clearance: Mapped[str] = mapped_column(String(20), nullable=False, default="public")
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    permissions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class HumanUser(Base):
    __tablename__ = "human_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    sessions: Mapped[list["HumanSession"]] = relationship(back_populates="user")


class HumanSession(Base):
    __tablename__ = "human_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("human_users.id"), nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped[HumanUser] = relationship(back_populates="sessions")


class TaskContext(Base):
    """Server-managed execution context for one agent task.

    The gateway issues the opaque identifier. Agents may pass it back on later
    calls, but they cannot choose its value or erase the artifacts the gateway
    recorded against it.
    """

    __tablename__ = "task_contexts"
    __table_args__ = (Index("ix_task_contexts_owner", "owner_agent_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    owner_agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), nullable=False, index=True)
    label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TaskArtifactAccess(Base):
    """Append-only record of an artifact returned into a task context."""

    __tablename__ = "task_artifact_access"
    __table_args__ = (
        UniqueConstraint("task_id", "artifact_id", "operation", name="uq_task_artifact_operation"),
        Index("ix_task_artifact_task", "task_id"),
        Index("ix_task_artifact_artifact", "artifact_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("task_contexts.id"), nullable=False)
    artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id"), nullable=False)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), nullable=False)
    operation: Mapped[str] = mapped_column(String(60), nullable=False)
    accessed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class ProvenanceSource(Base):
    """A verified ingestion event performed by a trusted gateway adapter."""

    __tablename__ = "provenance_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_type: Mapped[str] = mapped_column(String(50), nullable=False)
    classification: Mapped[str] = mapped_column(String(10), nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    origin_agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), nullable=False)
    source_identifier: Mapped[str | None] = mapped_column(String(300), nullable=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    artifact_type: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    classification: Mapped[str] = mapped_column(String(10), nullable=False)
    contains_untrusted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    confirmed_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    contains_confirmed_malicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sensitivity: Mapped[str] = mapped_column(String(20), nullable=False, default="internal")
    source_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    created_by_agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), nullable=False, index=True)
    provenance_source_id: Mapped[int | None] = mapped_column(
        ForeignKey("provenance_sources.id"), nullable=True, unique=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    extra_data: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)

    provenance_source: Mapped[ProvenanceSource | None] = relationship()
    creator: Mapped[Agent] = relationship()
    parent_links: Mapped[list["ArtifactLineage"]] = relationship(
        foreign_keys="ArtifactLineage.child_artifact_id",
        back_populates="child",
    )
    child_links: Mapped[list["ArtifactLineage"]] = relationship(
        foreign_keys="ArtifactLineage.parent_artifact_id",
        back_populates="parent",
    )


class ArtifactLineage(Base):
    __tablename__ = "artifact_lineage"
    __table_args__ = (
        UniqueConstraint("parent_artifact_id", "child_artifact_id", name="uq_lineage_edge"),
        Index("ix_lineage_child", "child_artifact_id"),
        Index("ix_lineage_parent", "parent_artifact_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id"), nullable=False)
    child_artifact_id: Mapped[str] = mapped_column(ForeignKey("artifacts.id"), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(30), nullable=False, default="derived_from")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    parent: Mapped[Artifact] = relationship(foreign_keys=[parent_artifact_id], back_populates="child_links")
    child: Mapped[Artifact] = relationship(foreign_keys=[child_artifact_id], back_populates="parent_links")


class ToolRequest(Base):
    __tablename__ = "tool_requests"
    __table_args__ = (Index("ix_tool_requests_created", "created_at"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(String(60), nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    input_artifact_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    # Immutable snapshot of the exact reviewed targets (artifact id + SHA-256).
    target_snapshot: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    destination: Mapped[str | None] = mapped_column(String(300), nullable=True)
    destination_type: Mapped[str] = mapped_column(String(30), nullable=False, default="unknown")
    policy_decision: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    reasons: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False, default=list)
    risk_flags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    agent: Mapped[Agent] = relationship()
    approval: Mapped["Approval | None"] = relationship(back_populates="tool_request", uselist=False)


class Approval(Base):
    __tablename__ = "approvals"
    __table_args__ = (Index("ix_approvals_status_expires", "status", "expires_at"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tool_request_id: Mapped[str] = mapped_column(ForeignKey("tool_requests.id"), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="PENDING", index=True)
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    decided_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("human_users.id"), nullable=True)
    decided_by_username: Mapped[str | None] = mapped_column(String(80), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decision_note: Mapped[str | None] = mapped_column(String(500), nullable=True)

    tool_request: Mapped[ToolRequest] = relationship(back_populates="approval")
    decided_by: Mapped[HumanUser | None] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_timestamp", "timestamp"),
        Index("ix_audit_event", "event_type"),
        Index("ix_audit_correlation", "correlation_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="info")
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provenance_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    artifact_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class ToolRequestStateTransition(Base):
    """Immutable event history for every ToolRequest state transition.

    The tool_requests row still needs legitimate status updates, so it cannot
    be globally append-only. This table records each transition and is itself
    protected by append-only triggers.
    """

    __tablename__ = "tool_request_state_transitions"
    __table_args__ = (
        Index("ix_tool_request_transition_request", "tool_request_id", "id"),
        Index("ix_tool_request_transition_time", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tool_request_id: Mapped[str] = mapped_column(ForeignKey("tool_requests.id"), nullable=False)
    from_status: Mapped[str] = mapped_column(String(30), nullable=False)
    to_status: Mapped[str] = mapped_column(String(30), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(120), nullable=True)
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(80), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    # HMAC-SHA256 over the transition facts. Combined with append-only triggers
    # this detects both row edits and history truncation by a DB-level attacker.
    integrity: Mapped[str] = mapped_column(String(64), nullable=False, default="")
