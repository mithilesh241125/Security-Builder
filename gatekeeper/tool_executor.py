"""Allowlisted tool execution layer.

This is the ONLY code that can operate the simulated email, file, document and
customer services. AI agents never receive those service objects or their
credentials; they can only submit requests to the gateway.

Tools are allowlisted twice: parameter schemas exist for known tools, and
execute() refuses anything not in ALLOWED_TOOLS. run_code has a schema only
so the policy engine can reject it cleanly; it has no implementation here.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from database.models import Agent, Artifact
from database.schemas import (
    CustomerFields,
    DeleteFileParams,
    ReadEmailParams,
    RunCodeParams,
    SearchDocumentsParams,
    SendEmailParams,
    UpdateCustomerRecordParams,
)
from security.taint_tracker import TaintTracker
from tools.mock_company_db import MockCompanyDB
from tools.mock_documents import MockDocumentService
from tools.mock_email import MockEmailService
from tools.mock_files import MockFileService


class ToolExecutionError(RuntimeError):
    """A tool failed safely before completing its simulated operation."""


class ResourceNotFoundError(ToolExecutionError):
    """A referenced message, file or customer does not exist."""


class ToolNotAllowedError(ToolExecutionError):
    """The executor was asked to run a tool outside the explicit allowlist."""


ALLOWED_TOOLS = frozenset(
    {"read_email", "search_documents", "send_email", "delete_file", "update_customer_record"}
)

PARAMETER_MODELS: dict[str, type[BaseModel]] = {
    "read_email": ReadEmailParams,
    "search_documents": SearchDocumentsParams,
    "send_email": SendEmailParams,
    "delete_file": DeleteFileParams,
    "update_customer_record": UpdateCustomerRecordParams,
    "run_code": RunCodeParams,
}


class ToolExecutor:
    def __init__(
        self,
        mock_email: MockEmailService,
        mock_files: MockFileService,
        mock_documents: MockDocumentService,
        mock_company_db: MockCompanyDB,
        taint_tracker: TaintTracker,
    ) -> None:
        self.mock_email = mock_email
        self.mock_files = mock_files
        self.mock_documents = mock_documents
        self.mock_company_db = mock_company_db
        self.taint_tracker = taint_tracker

    @staticmethod
    def has_parameter_schema(tool_name: str) -> bool:
        return tool_name in PARAMETER_MODELS

    @staticmethod
    def validate_parameters(tool_name: str, raw_parameters: dict[str, Any]) -> dict[str, Any]:
        """Validate and canonicalize parameters. Raises ValidationError on bad input."""
        model = PARAMETER_MODELS.get(tool_name)
        if model is None:
            raise KeyError(tool_name)
        return model.model_validate(raw_parameters).model_dump(mode="json", exclude_none=True)

    def resolve_target_artifact_ids(self, tool_name: str, parameters: dict[str, Any]) -> list[str]:
        """Ask trusted simulated services which artifacts a request targets.

        This closes a provenance gap: an agent cannot hide an attachment or
        email target from policy evaluation by omitting it from input ids.
        """
        if tool_name == "read_email":
            message = self.mock_email.get_message(parameters.get("message_id", ""))
            if message is None:
                raise ResourceNotFoundError("Email message not found")
            return [message.artifact_id]
        if tool_name == "send_email" and parameters.get("attachment"):
            mock_file = self.mock_files.get_by_filename(parameters["attachment"])
            if mock_file is None:
                raise ResourceNotFoundError("Attachment not found")
            return [mock_file.artifact_id]
        if tool_name == "delete_file":
            mock_file = self.mock_files.get_by_filename(parameters.get("filename", ""))
            if mock_file is None:
                raise ResourceNotFoundError("File not found")
            return [mock_file.artifact_id]
        if tool_name == "update_customer_record":
            if self.mock_company_db.get_customer(parameters.get("customer_id", "")) is None:
                raise ResourceNotFoundError("Customer record not found")
        return []

    def execute(
        self,
        session: Session,
        *,
        tool_name: str,
        parameters: dict[str, Any],
        agent: Agent,
        request_id: str,
    ) -> dict[str, Any]:
        if tool_name not in ALLOWED_TOOLS:
            raise ToolNotAllowedError("Tool is not executable through the allowlisted executor")
        try:
            params = self.validate_parameters(tool_name, parameters)
        except (KeyError, ValidationError) as exc:
            raise ToolExecutionError("Tool parameters failed validation") from exc

        dispatch = {
            "read_email": self._read_email,
            "search_documents": self._search_documents,
            "send_email": self._send_email,
            "delete_file": self._delete_file,
            "update_customer_record": self._update_customer_record,
        }
        return dispatch[tool_name](session, params=params, agent=agent, request_id=request_id)

    # ---- Individual simulated tools ----

    def _read_email(self, session: Session, *, params: dict, agent: Agent, request_id: str) -> dict:
        message = self.mock_email.get_message(params["message_id"])
        if message is None:
            raise ResourceNotFoundError("Email message not found")
        source_artifact = session.get(Artifact, message.artifact_id)
        if source_artifact is None:
            raise ToolExecutionError("Email provenance artifact is missing")
        output = self.taint_tracker.record_derived_artifact(
            session,
            creator_agent_id=agent.id,
            artifact_type="tool_output",
            title=f"Email output: {message.subject}"[:250],
            content=message.body,
            inputs=[source_artifact],
            extra_data={
                "tool_name": "read_email",
                "tool_request_id": request_id,
                "message_id": message.message_id,
            },
        )
        return {
            "message_id": message.message_id,
            "sender": message.sender,
            "subject": message.subject,
            "body": message.body,
            "output_artifact_id": output.id,
        }

    def _search_documents(self, session: Session, *, params: dict, agent: Agent, request_id: str) -> dict:
        documents = self.mock_documents.search(params["query"], agent.clearance)
        results: list[dict[str, Any]] = []
        artifacts: list[Artifact] = []
        for document in documents:
            artifact = session.get(Artifact, document.artifact_id)
            if artifact is None:
                raise ToolExecutionError("Document provenance artifact is missing")
            artifacts.append(artifact)
            results.append(
                {
                    "doc_id": document.doc_id,
                    "title": document.title,
                    "sensitivity": document.sensitivity,
                    "artifact_id": document.artifact_id,
                    "content": document.content,
                }
            )
        output_artifact_id = None
        if artifacts:
            output = self.taint_tracker.record_derived_artifact(
                session,
                creator_agent_id=agent.id,
                artifact_type="tool_output",
                title=f"Search results: {params['query']}"[:250],
                content="\n\n".join(document.content for document in documents),
                inputs=artifacts,
                extra_data={
                    "tool_name": "search_documents",
                    "tool_request_id": request_id,
                    "doc_ids": [document.doc_id for document in documents],
                },
            )
            output_artifact_id = output.id
        return {"query": params["query"], "results": results, "output_artifact_id": output_artifact_id}

    def _send_email(self, session: Session, *, params: dict, agent: Agent, request_id: str) -> dict:
        attachment = params.get("attachment")
        if attachment and self.mock_files.get_by_filename(attachment) is None:
            raise ResourceNotFoundError("Attachment not found")
        sent = self.mock_email.send(
            recipient=params["recipient"],
            subject=params["subject"],
            body=params["body"],
            attachment=attachment,
            agent_id=agent.id,
        )
        return {
            "status": "sent",
            "simulated": True,
            "message": sent,
            "attachment": attachment,
        }

    def _delete_file(self, session: Session, *, params: dict, agent: Agent, request_id: str) -> dict:
        removed = self.mock_files.delete(params["filename"])
        if removed is None:
            raise ResourceNotFoundError("File not found")
        return {"status": "deleted", "simulated": True, "filename": removed.filename}

    def _update_customer_record(self, session: Session, *, params: dict, agent: Agent, request_id: str) -> dict:
        fields: dict[str, str] = params["fields"]
        # Re-validate to keep the tool safe even if called with unvalidated parameters.
        cleaned = CustomerFields.model_validate(fields).model_dump(exclude_none=True)
        updated = self.mock_company_db.update_customer(params["customer_id"], cleaned)
        if updated is None:
            raise ResourceNotFoundError("Customer record not found")
        return {"status": "updated", "simulated": True, "customer": updated}
