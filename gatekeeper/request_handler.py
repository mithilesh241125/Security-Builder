"""Central orchestration of ingestion, artifact creation, tool requests and approvals.

Flow for a tool request:
  authenticated agent -> parameter validation -> resolve trusted targets
  -> policy evaluation -> ALLOW (execute) | BLOCK (record only) | REQUIRE_APPROVAL
  -> human review -> revalidate -> execute exact reviewed request or deny.

Fail-closed boundaries:
  * policy exceptions become BLOCK
  * execution exceptions become a failed request and never a success response
  * approval decisions are serialized and single-use
"""
from __future__ import annotations

import logging
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from database.db import utcnow
from database.models import Agent, Approval, Artifact, HumanUser, ToolRequest
from database.schemas import (
    ArtifactCreate,
    ExternalIngestRequest,
    InternalIngestRequest,
    FILENAME_PATTERN,
    ToolRequestCreate,
)
from gatekeeper.agent_auth import permissions_for_human
from gatekeeper.config import Settings
from gatekeeper.tool_executor import (
    ResourceNotFoundError,
    ToolExecutionError,
    ToolExecutor,
)
from security.approval_manager import ApprovalManager
from security.audit_logger import AuditLogger
from security.origin_tagger import SENSITIVITY_RANK, max_sensitivity
from security.policy_engine import (
    ActorFact,
    ArtifactFact,
    Decision,
    EvaluationContext,
    PolicyEngine,
    PolicyResult,
)
from security.provenance import ProvenanceService
from security.serializers import (
    agent_summary,
    approval_summary,
    artifact_detail,
    artifact_summary,
    iso,
    request_summary,
)
from security.taint_tracker import TaintTracker
from tools.mock_company_db import MockCompanyDB
from tools.mock_documents import MockDocument, MockDocumentService
from tools.mock_email import MockEmailService, MockMessage
from tools.mock_files import MockFile, MockFileService

logger = logging.getLogger("bouncer.workflow")


@dataclass(frozen=True)
class RevalidationResult:
    ok: bool
    codes: tuple[str, ...]


class RequestHandler:
    def __init__(
        self,
        *,
        settings: Settings,
        policy_engine: PolicyEngine,
        tool_executor: ToolExecutor,
        approval_manager: ApprovalManager,
        taint_tracker: TaintTracker,
        provenance: ProvenanceService,
        audit: AuditLogger,
        mock_email: MockEmailService,
        mock_files: MockFileService,
        mock_documents: MockDocumentService,
        mock_company_db: MockCompanyDB,
    ) -> None:
        self.settings = settings
        self.policy_engine = policy_engine
        self.executor = tool_executor
        self.approvals = approval_manager
        self.taint_tracker = taint_tracker
        self.provenance = provenance
        self.audit = audit
        self.mock_email = mock_email
        self.mock_files = mock_files
        self.mock_documents = mock_documents
        self.mock_company_db = mock_company_db
        self._approval_lock = threading.RLock()

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _validation_exception(exc: ValidationError, message: str) -> HTTPException:
        # Never echo input values back; they may contain sensitive data.
        errors = [
            {"loc": list(error.get("loc", [])), "msg": error.get("msg", "Invalid value"), "type": error.get("type", "value_error")}
            for error in exc.errors()
        ]
        return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail={"message": message, "errors": errors})

    def _deny_agent(self, session: Session, agent: Agent, permission: str, action: str) -> HTTPException:
        self.audit.log(
            session,
            event_type="authorization.denied",
            outcome="DENIED",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            severity="warning",
            resource_type="permission",
            resource_id=permission,
            details={"action": action, "permission": permission},
        )
        session.commit()
        return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Agent lacks permission: {permission}")

    def _ensure_agent_permission(self, session: Session, agent: Agent, permission: str, action: str) -> None:
        if permission not in agent.permissions:
            raise self._deny_agent(session, agent, permission, action)

    def _validate_artifact_clearance(self, agent: Agent, artifacts: list[Artifact]) -> bool:
        agent_rank = SENSITIVITY_RANK.get(agent.clearance, -1)
        return all(agent_rank >= SENSITIVITY_RANK.get(item.sensitivity, 99) for item in artifacts)

    # ------------------------------------------------------------------
    # Ingestion and artifacts
    # ------------------------------------------------------------------

    def ingest_external(
        self, session: Session, agent: Agent, payload: ExternalIngestRequest
    ) -> dict[str, Any]:
        self._ensure_agent_permission(session, agent, "ingest:external", "ingest_external")
        return self._ingest(session, agent, "external", payload)

    def ingest_internal(
        self, session: Session, agent: Agent, payload: InternalIngestRequest
    ) -> dict[str, Any]:
        self._ensure_agent_permission(session, agent, "ingest:internal", "ingest_internal")
        return self._ingest(session, agent, "internal", payload)

    def _ingest(self, session: Session, agent: Agent, route: str, payload: Any) -> dict[str, Any]:
        extra = dict(payload.metadata)
        filename: str | None = None

        if payload.source_type in {"external_email", "internal_email"}:
            # The gateway generates message ids; an agent cannot choose or spoof them.
            extra["message_id"] = f"msg_{uuid.uuid4().hex}"
        if payload.source_type == "internal_file":
            filename = extra.get("filename", "")
            if not re.fullmatch(FILENAME_PATTERN, filename) or ".." in filename:
                raise HTTPException(status_code=422, detail="internal_file requires a safe metadata.filename")
        if payload.source_type == "internal_document":
            extra["doc_id"] = extra.get("doc_id") or f"doc_{uuid.uuid4().hex[:12]}"

        artifact = self.provenance.ingest(
            session,
            agent,
            route,
            source_type=payload.source_type,
            content=payload.content,
            source_identifier=payload.source_identifier,
            title=payload.title,
            sensitivity=getattr(payload, "sensitivity", None),
            metadata=extra,
        )

        if artifact.source_type in {"external_email", "internal_email"}:
            self.mock_email.register_inbox_message(
                MockMessage(
                    message_id=artifact.extra_data["message_id"],
                    artifact_id=artifact.id,
                    sender=payload.source_identifier or "unknown",
                    subject=artifact.title,
                    body=artifact.content,
                    recipient=artifact.extra_data.get("recipient", "inbox@company.example"),
                    received_at=artifact.created_at,
                )
            )
        elif artifact.source_type == "internal_file":
            assert filename is not None
            self.mock_files.register(
                MockFile(
                    filename=filename,
                    artifact_id=artifact.id,
                    content=artifact.content,
                    sensitivity=artifact.sensitivity,
                    classification=artifact.classification,
                )
            )
        elif artifact.source_type == "internal_document":
            self.mock_documents.register(
                MockDocument(
                    doc_id=artifact.extra_data["doc_id"],
                    artifact_id=artifact.id,
                    title=artifact.title,
                    content=artifact.content,
                    sensitivity=artifact.sensitivity,
                )
            )

        self.audit.log(
            session,
            event_type="artifact.ingested",
            outcome="SUCCESS",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            resource_type="artifact",
            resource_id=artifact.id,
            details={
                "route": route,
                "source_type": artifact.source_type,
                "classification": artifact.classification,
                "contains_untrusted": artifact.contains_untrusted,
                "sensitivity": artifact.sensitivity,
                "source_adapter": agent.id,
            },
        )
        session.commit()
        return artifact_detail(session, artifact)

    def create_artifact(self, session: Session, agent: Agent, payload: ArtifactCreate) -> dict[str, Any]:
        self._ensure_agent_permission(session, agent, "artifacts:create", "create_artifact")
        input_ids = list(dict.fromkeys(payload.input_artifact_ids))
        artifacts, missing = self.provenance.load_artifacts(session, input_ids)
        if missing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="One or more input artifacts were not found")
        if artifacts and not self._validate_artifact_clearance(agent, artifacts):
            self.audit.log(
                session,
                event_type="authorization.denied",
                outcome="DENIED",
                actor_type=agent.identity_type,
                actor_id=agent.id,
                severity="warning",
                resource_type="artifact",
                details={"action": "create_artifact", "reason": "insufficient_data_clearance"},
            )
            session.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent clearance is too low for an input artifact")

        derived = self.taint_tracker.record_derived_artifact(
            session,
            creator_agent_id=agent.id,
            artifact_type=payload.artifact_type,
            title=payload.title,
            content=payload.content,
            inputs=artifacts,
            extra_data=dict(payload.metadata),
        )
        self.audit.log(
            session,
            event_type="artifact.derived",
            outcome="SUCCESS",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            resource_type="artifact",
            resource_id=derived.id,
            details={
                "artifact_type": derived.artifact_type,
                "classification": derived.classification,
                "contains_untrusted": derived.contains_untrusted,
                "contains_confirmed_malicious": derived.contains_confirmed_malicious,
                "sensitivity": derived.sensitivity,
                "input_artifact_ids": input_ids,
            },
        )
        session.commit()
        return artifact_detail(session, derived)

    def get_artifact_for_agent(self, session: Session, agent: Agent, artifact_id: str) -> dict[str, Any]:
        self._ensure_agent_permission(session, agent, "artifacts:read", "read_artifact")
        artifact = self.provenance.get_with_lineage(session, artifact_id)
        if artifact is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")
        if not self._validate_artifact_clearance(agent, [artifact]):
            self.audit.log(
                session,
                event_type="authorization.denied",
                outcome="DENIED",
                actor_type=agent.identity_type,
                actor_id=agent.id,
                severity="warning",
                resource_type="artifact",
                resource_id=artifact.id,
                details={"action": "read_artifact", "reason": "insufficient_data_clearance"},
            )
            session.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Agent clearance is too low for this artifact")
        return artifact_detail(session, artifact)

    def list_artifacts_for_agent(self, session: Session, agent: Agent, limit: int = 100) -> dict[str, Any]:
        self._ensure_agent_permission(session, agent, "artifacts:read", "list_artifacts")
        items = [
            artifact_summary(item)
            for item in self.provenance.list_artifacts(session, limit=limit)
            if self._validate_artifact_clearance(agent, [item])
        ]
        return {"artifacts": items, "count": len(items)}

    # ------------------------------------------------------------------
    # Tool requests
    # ------------------------------------------------------------------

    def _actor_fact(self, agent: Agent) -> ActorFact:
        return ActorFact(
            id=agent.id,
            is_active=agent.is_active,
            clearance=agent.clearance,
            permissions=frozenset(agent.permissions),
        )

    @staticmethod
    def _artifact_fact(artifact: Artifact) -> ArtifactFact:
        return ArtifactFact(
            id=artifact.id,
            classification=artifact.classification,
            contains_untrusted=artifact.contains_untrusted,
            sensitivity=artifact.sensitivity,
            confirmed_malicious=artifact.confirmed_malicious,
            contains_confirmed_malicious=artifact.contains_confirmed_malicious,
        )

    def _destination(self, tool_name: str, parameters: dict[str, Any]) -> tuple[str, str | None]:
        if tool_name == "send_email":
            recipient = str(parameters.get("recipient", ""))
            domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""
            internal = domain in self.policy_engine.config.context.internal_email_domains
            return ("internal" if internal else "external"), recipient
        if tool_name in {"read_email", "search_documents"}:
            return "agent", "requesting_agent"
        if tool_name == "delete_file":
            return "internal_system", "mock_file_service"
        if tool_name == "update_customer_record":
            return "internal_system", "mock_company_db"
        return "unknown", None

    def _build_context(
        self,
        agent: Agent,
        tool_name: str,
        parameters: dict[str, Any],
        artifacts: list[Artifact],
    ) -> tuple[EvaluationContext, str, str | None]:
        destination_type, destination = self._destination(tool_name, parameters)
        unverified = len(artifacts) == 0 and tool_name in {"send_email", "update_customer_record"}
        ctx = EvaluationContext(
            agent=self._actor_fact(agent),
            tool_name=tool_name,
            destination_type=destination_type,
            destination=agent.id if destination == "requesting_agent" else destination,
            artifacts=tuple(self._artifact_fact(item) for item in artifacts),
            unverified_inputs=unverified,
        )
        return ctx, destination_type, ctx.destination

    def _prepare_known_tool(
        self,
        session: Session,
        tool_name: str,
        canonical_parameters: dict[str, Any],
        declared_input_ids: list[str],
    ) -> tuple[list[str], list[Artifact], list[str]]:
        try:
            target_ids = self.executor.resolve_target_artifact_ids(tool_name, canonical_parameters)
        except ResourceNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        all_ids = list(dict.fromkeys(list(declared_input_ids) + target_ids))
        artifacts, missing = self.provenance.load_artifacts(session, all_ids)
        if missing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="One or more input artifacts were not found")
        return all_ids, artifacts, target_ids

    def submit_tool_request(
        self, session: Session, agent: Agent, payload: ToolRequestCreate
    ) -> dict[str, Any]:
        tool_name = payload.tool_name
        declared_ids = list(dict.fromkeys(payload.input_artifact_ids))
        known_tool = self.executor.has_parameter_schema(tool_name)

        all_ids = declared_ids
        artifacts: list[Artifact] = []
        if known_tool:
            try:
                parameters = self.executor.validate_parameters(tool_name, payload.parameters)
            except ValidationError as exc:
                raise self._validation_exception(exc, "Invalid tool parameters") from exc
            all_ids, artifacts, _ = self._prepare_known_tool(session, tool_name, parameters, declared_ids)
            ctx, destination_type, destination = self._build_context(agent, tool_name, parameters, artifacts)
        else:
            # Unknown tools are never executed. Keep the raw object only for the audit record.
            parameters = payload.parameters
            ctx, destination_type, destination = self._build_context(agent, tool_name, parameters, [])

        try:
            policy_result: PolicyResult = self.policy_engine.evaluate(ctx)
        except Exception as exc:  # fail closed on any policy failure
            logger.exception("Policy evaluation failed for tool %s", tool_name)
            policy_result = PolicyResult(
                decision=Decision.BLOCK,
                reasons=[
                    {
                        "code": "policy_evaluation_failed",
                        "message": "Policy evaluation failed; the request was blocked as a precaution.",
                    }
                ],
                risk_flags=["fail_closed"],
            )

        now = utcnow()
        request = ToolRequest(
            id=f"req_{uuid.uuid4().hex}",
            agent_id=agent.id,
            tool_name=tool_name,
            parameters=parameters,
            input_artifact_ids=all_ids,
            destination=destination,
            destination_type=destination_type,
            policy_decision=policy_result.decision.value,
            status="evaluating",
            reasons=[reason.model_dump() for reason in policy_result.reasons],
            risk_flags=list(policy_result.risk_flags),
            created_at=now,
        )
        session.add(request)
        session.flush()

        self.audit.log(
            session,
            event_type="tool.requested",
            outcome="RECEIVED",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            resource_type="tool_request",
            resource_id=request.id,
            correlation_id=request.id,
            details={
                "tool_name": tool_name,
                "destination_type": destination_type,
                "decision": policy_result.decision.value,
                "risk_flags": policy_result.risk_flags,
                "input_count": len(all_ids),
            },
        )

        if policy_result.decision == Decision.BLOCK:
            request.status = "blocked"
            request.decided_at = now
            self.audit.log(
                session,
                event_type="tool.blocked",
                outcome="BLOCKED",
                actor_type=agent.identity_type,
                actor_id=agent.id,
                severity="warning",
                resource_type="tool_request",
                resource_id=request.id,
                correlation_id=request.id,
                details={
                    "tool_name": tool_name,
                    "reason_codes": [reason.code for reason in policy_result.reasons],
                    "risk_flags": policy_result.risk_flags,
                },
            )
            session.commit()
            return request_summary(session, request)

        if policy_result.decision == Decision.REQUIRE_APPROVAL:
            request.status = "pending_approval"
            approval = self.approvals.create_for_request(session, request)
            self.audit.log(
                session,
                event_type="approval.created",
                outcome="PENDING_REVIEW",
                actor_type=agent.identity_type,
                actor_id=agent.id,
                severity="warning",
                resource_type="approval",
                resource_id=approval.id,
                correlation_id=request.id,
                details={
                    "tool_name": tool_name,
                    "risk_flags": policy_result.risk_flags,
                    "expires_at": iso(approval.expires_at),
                },
            )
            session.commit()
            return request_summary(session, request)

        # ALLOW: only low-impact actions reach here under the shipped policy.
        request.status = "authorized"
        request.decided_at = now
        self.audit.log(
            session,
            event_type="tool.allowed",
            outcome="ALLOWED",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            resource_type="tool_request",
            resource_id=request.id,
            correlation_id=request.id,
            details={"tool_name": tool_name, "risk_flags": policy_result.risk_flags},
        )
        session.commit()
        return self._execute_authorized(session, request.id, agent)

    def _execute_authorized(self, session: Session, request_id: str, agent: Agent) -> dict[str, Any]:
        """Execute a previously committed ALLOW or human-APPROVED request exactly once."""
        request = session.get(ToolRequest, request_id)
        if request is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool request not found")
        actor_type = agent.identity_type
        actor_id = agent.id
        try:
            result = self.executor.execute(
                session,
                tool_name=request.tool_name,
                parameters=request.parameters,
                agent=agent,
                request_id=request.id,
            )
        except Exception as exc:
            logger.error("Tool execution failed for request %s: %s", request_id, type(exc).__name__)
            session.rollback()
            failed = session.get(ToolRequest, request_id)
            if failed is not None:
                failed.status = "failed"
                failed.result = {"error": "Tool execution failed safely", "error_type": type(exc).__name__}
                failed.executed_at = None
                self.audit.log(
                    session,
                    event_type="tool.failed",
                    outcome="FAILED",
                    actor_type=actor_type,
                    actor_id=actor_id,
                    severity="error",
                    resource_type="tool_request",
                    resource_id=request_id,
                    correlation_id=request_id,
                    details={"tool_name": failed.tool_name, "error_type": type(exc).__name__},
                )
                session.commit()
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Tool execution failed safely") from exc

        request.status = "executed"
        request.executed_at = utcnow()
        request.result = result
        self.audit.log(
            session,
            event_type="tool.executed",
            outcome="SUCCESS",
            actor_type=agent.identity_type,
            actor_id=agent.id,
            resource_type="tool_request",
            resource_id=request.id,
            correlation_id=request.id,
            details={
                "tool_name": request.tool_name,
                "status": result.get("status") if isinstance(result, dict) else None,
                "output_artifact_id": result.get("output_artifact_id") if isinstance(result, dict) else None,
            },
        )
        session.commit()
        return request_summary(session, request)

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------

    def _revalidate(self, session: Session, request: ToolRequest) -> RevalidationResult:
        """Re-check identity, permissions, targets and policy before approved execution."""
        codes: list[str] = []
        agent = session.get(Agent, request.agent_id)
        if agent is None or not agent.is_active:
            return RevalidationResult(False, ("agent_inactive_or_missing",))
        if not self.executor.has_parameter_schema(request.tool_name):
            return RevalidationResult(False, ("tool_no_longer_available",))

        try:
            parameters = self.executor.validate_parameters(request.tool_name, request.parameters)
        except ValidationError:
            return RevalidationResult(False, ("parameters_no_longer_valid",))

        try:
            target_ids = self.executor.resolve_target_artifact_ids(request.tool_name, parameters)
        except ResourceNotFoundError:
            return RevalidationResult(False, ("target_resource_missing",))

        all_ids = list(dict.fromkeys(list(request.input_artifact_ids) + target_ids))
        artifacts, missing = self.provenance.load_artifacts(session, all_ids)
        if missing:
            return RevalidationResult(False, ("referenced_artifact_missing",))

        ctx, _, _ = self._build_context(agent, request.tool_name, parameters, artifacts)
        try:
            fresh = self.policy_engine.evaluate(ctx)
        except Exception:
            logger.exception("Policy revalidation failed for request %s", request.id)
            return RevalidationResult(False, ("policy_evaluation_failed",))

        if fresh.decision == Decision.BLOCK:
            codes.extend(reason.code for reason in fresh.reasons)
            return RevalidationResult(False, tuple(codes) or ("policy_blocked",))
        return RevalidationResult(True, ())

    def _approval_payload(self, session: Session, approval: Approval) -> dict[str, Any]:
        data = approval_summary(approval)
        data["request"] = request_summary(session, approval.tool_request)
        return data

    def decide_approval(
        self,
        session: Session,
        human: HumanUser,
        approval_id: str,
        decision: str,
        note: str | None,
    ) -> dict[str, Any]:
        if "approvals:decide" not in permissions_for_human(human):
            self.audit.log(
                session,
                event_type="authorization.denied",
                outcome="DENIED",
                actor_type="human",
                actor_id=human.username,
                severity="warning",
                resource_type="approval",
                resource_id=approval_id,
                details={"action": "decide_approval", "role": human.role},
            )
            session.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Human role cannot decide approvals")

        with self._approval_lock:
            approval = self.approvals.get(session, approval_id)
            if approval is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
            request = approval.tool_request
            now = utcnow()

            # Expire lazily at decision time as well as on list/startup.
            if approval.status == "PENDING" and approval.expires_at <= now:
                if self.approvals.transition(session, approval, "EXPIRED", now=now):
                    request.status = "expired"
                    request.decided_at = now
                    self.audit.log(
                        session,
                        event_type="approval.expired",
                        outcome="EXPIRED",
                        actor_type="human",
                        actor_id=human.username,
                        severity="warning",
                        resource_type="approval",
                        resource_id=approval.id,
                        correlation_id=request.id,
                        details={"tool_name": request.tool_name},
                    )
                    session.commit()
                else:
                    session.rollback()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Approval has expired")

            if approval.status != "PENDING":
                self.audit.log(
                    session,
                    event_type="approval.replay_rejected",
                    outcome="REJECTED",
                    actor_type="human",
                    actor_id=human.username,
                    severity="warning",
                    resource_type="approval",
                    resource_id=approval.id,
                    correlation_id=request.id,
                    details={"status": approval.status},
                )
                session.commit()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Approval has already been decided, expired or invalidated",
                )

            if not self.approvals.fingerprint_matches(approval, request):
                if self.approvals.transition(session, approval, "INVALIDATED", actor=human, now=now):
                    request.status = "blocked"
                    request.decided_at = now
                    self.audit.log(
                        session,
                        event_type="approval.tampered",
                        outcome="INVALIDATED",
                        actor_type="human",
                        actor_id=human.username,
                        severity="critical",
                        resource_type="approval",
                        resource_id=approval.id,
                        correlation_id=request.id,
                        details={"reason": "request_fingerprint_mismatch"},
                    )
                    session.commit()
                else:
                    session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Approval integrity check failed; the request was invalidated",
                )

            if decision == "DENY":
                if not self.approvals.transition(session, approval, "DENIED", actor=human, note=note, now=now):
                    session.rollback()
                    raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Approval was already decided")
                request.status = "denied"
                request.decided_at = now
                self.audit.log(
                    session,
                    event_type="approval.denied",
                    outcome="DENIED",
                    actor_type="human",
                    actor_id=human.username,
                    severity="warning",
                    resource_type="approval",
                    resource_id=approval.id,
                    correlation_id=request.id,
                    details={"tool_name": request.tool_name, "has_comment": note is not None},
                )
                session.commit()
                return self._approval_payload(session, approval)

            # decision == "APPROVE": revalidate before consuming the approval.
            revalidation = self._revalidate(session, request)
            if not revalidation.ok:
                if self.approvals.transition(session, approval, "INVALIDATED", actor=human, note=note, now=now):
                    request.status = "blocked"
                    request.decided_at = now
                    self.audit.log(
                        session,
                        event_type="approval.revalidation_failed",
                        outcome="INVALIDATED",
                        actor_type="human",
                        actor_id=human.username,
                        severity="critical",
                        resource_type="approval",
                        resource_id=approval.id,
                        correlation_id=request.id,
                        details={"tool_name": request.tool_name, "reason_codes": list(revalidation.codes)},
                    )
                    session.commit()
                else:
                    session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Approval could not be revalidated: " + ", ".join(revalidation.codes),
                )

            if not self.approvals.transition(session, approval, "APPROVED", actor=human, note=note, now=now):
                session.rollback()
                self.audit.log(
                    session,
                    event_type="approval.replay_rejected",
                    outcome="REJECTED",
                    actor_type="human",
                    actor_id=human.username,
                    severity="warning",
                    resource_type="approval",
                    resource_id=approval_id,
                    correlation_id=approval.tool_request_id,
                    details={"reason": "concurrent_state_change"},
                )
                session.commit()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Approval was already decided")

            request.status = "authorized"
            request.decided_at = now
            self.audit.log(
                session,
                event_type="approval.approved",
                outcome="APPROVED",
                actor_type="human",
                actor_id=human.username,
                severity="warning",
                resource_type="approval",
                resource_id=approval.id,
                correlation_id=request.id,
                details={
                    "tool_name": request.tool_name,
                    "risk_flags": list(request.risk_flags),
                    "has_comment": note is not None,
                },
            )
            session.commit()
            agent = session.get(Agent, request.agent_id)
            if agent is None or not agent.is_active:
                # Extremely small race window; fail closed and leave approval consumed.
                request.status = "failed"
                request.result = {"error": "Agent unavailable at execution time"}
                session.commit()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Agent unavailable at execution time")
            self._execute_authorized(session, request.id, agent)
            refreshed = self.approvals.get(session, approval_id)
            assert refreshed is not None
            return self._approval_payload(session, refreshed)

    def list_approvals(self, session: Session) -> dict[str, Any]:
        self.approvals.expire_overdue(session)
        items = self.approvals.list_all(session)
        pending = sorted(
            (item for item in items if item.status == "PENDING"), key=lambda item: item.expires_at
        )
        history = [item for item in items if item.status != "PENDING"]
        return {
            "pending_count": len(pending),
            "pending": [self._approval_payload(session, item) for item in pending],
            "history": [self._approval_payload(session, item) for item in history],
        }

    # ------------------------------------------------------------------
    # Agent administration (human admin only)
    # ------------------------------------------------------------------

    def set_agent_status(
        self, session: Session, human: HumanUser, agent_id: str, is_active: bool
    ) -> dict[str, Any]:
        if "agents:manage" not in permissions_for_human(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
        agent = session.get(Agent, agent_id)
        if agent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
        before = agent.is_active
        agent.is_active = is_active
        self.audit.log(
            session,
            event_type="agent.status_changed",
            outcome="UPDATED",
            actor_type="human",
            actor_id=human.username,
            severity="warning",
            resource_type="agent",
            resource_id=agent.id,
            details={"before": before, "after": is_active},
        )
        session.commit()
        return agent_summary(agent)
