"""Server-managed task/execution contexts.

The gateway, not the agent, decides which artifacts belong to a task. Agents
receive an opaque ``X-Task-Context`` identifier and may pass it back on later
calls. Artifacts returned by controlled operations are recorded against that
task. Policy evaluation unions:

* artifacts the agent declared,
* artifacts the gateway resolved from tool targets,
* artifacts the gateway previously returned inside the same task.

This closes the "omit input_artifact_ids" bypass without claiming to observe
every possible influence on an LLM answer.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import Agent, Artifact, TaskArtifactAccess, TaskContext

TASK_ID_PATTERN = r"^tsk_[0-9a-f]{32}$"
_TASK_ID_RE = re.compile(TASK_ID_PATTERN)


class TaskContextError(ValueError):
    """Raised when a supplied task context is malformed, unknown or closed."""


@dataclass(frozen=True)
class TaskInfo:
    task: TaskContext
    created: bool


def new_task_id() -> str:
    return f"tsk_{secrets.token_hex(16)}"


class TaskContextService:
    def resolve(self, session: Session, agent: Agent, supplied_id: str | None) -> TaskInfo:
        """Return the task for this call, creating a fresh one when none is supplied."""
        now = utcnow()
        if supplied_id:
            supplied_id = supplied_id.strip()
            if not _TASK_ID_RE.fullmatch(supplied_id):
                raise TaskContextError("Invalid task context identifier")
            task = session.get(TaskContext, supplied_id)
            if task is None:
                raise TaskContextError("Unknown task context")
            if task.owner_agent_id != agent.id:
                raise TaskContextError("Task context does not belong to this agent")
            if task.status != "active":
                raise TaskContextError("Task context is closed")
            task.last_seen_at = now
            return TaskInfo(task=task, created=False)

        task = TaskContext(
            id=new_task_id(),
            owner_agent_id=agent.id,
            status="active",
            created_at=now,
            last_seen_at=now,
        )
        session.add(task)
        session.flush()
        return TaskInfo(task=task, created=True)

    @staticmethod
    def record_access(
        session: Session,
        *,
        task: TaskContext,
        agent: Agent,
        artifact_ids: list[str] | tuple[str, ...],
        operation: str,
    ) -> None:
        """Record artifacts returned into a task. Duplicate accesses are idempotent."""
        if not artifact_ids:
            return
        existing = set(
            session.scalars(
                select(TaskArtifactAccess.artifact_id).where(
                    TaskArtifactAccess.task_id == task.id,
                    TaskArtifactAccess.operation == operation,
                )
            ).all()
        )
        now = utcnow()
        for artifact_id in dict.fromkeys(str(item) for item in artifact_ids):
            if not artifact_id or artifact_id in existing:
                continue
            session.add(
                TaskArtifactAccess(
                    task_id=task.id,
                    artifact_id=artifact_id,
                    agent_id=agent.id,
                    operation=operation[:60],
                    accessed_at=now,
                )
            )
            existing.add(artifact_id)

    @staticmethod
    def artifact_ids(session: Session, task_id: str) -> list[str]:
        return list(
            session.scalars(
                select(TaskArtifactAccess.artifact_id)
                .where(TaskArtifactAccess.task_id == task_id)
                .order_by(TaskArtifactAccess.id)
            ).all()
        )

    @staticmethod
    def artifacts(session: Session, task_id: str) -> list[Artifact]:
        ids = TaskContextService.artifact_ids(session, task_id)
        if not ids:
            return []
        rows = session.scalars(select(Artifact).where(Artifact.id.in_(ids))).all()
        by_id = {row.id: row for row in rows}
        return [by_id[item] for item in ids if item in by_id]

    @staticmethod
    def close(session: Session, task: TaskContext) -> TaskContext:
        if task.status == "active":
            task.status = "closed"
            task.closed_at = utcnow()
        return task

    @staticmethod
    def participants(session: Session, task_id: str) -> list[str]:
        return list(
            session.scalars(
                select(TaskArtifactAccess.agent_id)
                .where(TaskArtifactAccess.task_id == task_id)
                .distinct()
                .order_by(TaskArtifactAccess.agent_id)
            ).all()
        )
