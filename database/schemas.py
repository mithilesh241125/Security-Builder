"""Pydantic request schemas. Extra fields are rejected so agents cannot smuggle
trust labels, identity fields, policy decisions or approval fields into data.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ARTIFACT_ID_PATTERN = r"^art_[0-9a-f]{32}$"
FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _validate_metadata(value: dict[str, str]) -> dict[str, str]:
    if len(value) > 20:
        raise ValueError("metadata may contain at most 20 entries")
    for key, item in value.items():
        if not key or len(key) > 60:
            raise ValueError("metadata keys must be 1-60 characters")
        if len(item) > 1000:
            raise ValueError("metadata values must be at most 1000 characters")
    return value


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)


class ExternalIngestRequest(StrictModel):
    source_type: Literal["external_email", "external_web", "external_document"]
    content: str = Field(min_length=1, max_length=50_000)
    source_identifier: str | None = Field(default=None, max_length=300)
    title: str | None = Field(default=None, max_length=250)
    metadata: dict[str, str] = Field(default_factory=dict)

    _metadata_validator = field_validator("metadata")(_validate_metadata)


class InternalIngestRequest(StrictModel):
    source_type: Literal["internal_email", "internal_file", "internal_document", "internal_knowledge"]
    content: str = Field(min_length=1, max_length=50_000)
    source_identifier: str | None = Field(default=None, max_length=300)
    title: str | None = Field(default=None, max_length=250)
    sensitivity: Literal["public", "internal", "confidential", "restricted"] = "internal"
    metadata: dict[str, str] = Field(default_factory=dict)

    _metadata_validator = field_validator("metadata")(_validate_metadata)


class ArtifactCreate(StrictModel):
    artifact_type: Literal["generated_output", "summary", "analysis"] = "generated_output"
    title: str = Field(min_length=1, max_length=250)
    content: str = Field(min_length=1, max_length=50_000)
    input_artifact_ids: list[str] = Field(default_factory=list, max_length=20)
    metadata: dict[str, str] = Field(default_factory=dict)

    _metadata_validator = field_validator("metadata")(_validate_metadata)

    @field_validator("input_artifact_ids")
    @classmethod
    def _validate_artifact_ids(cls, value: list[str]) -> list[str]:
        import re

        for artifact_id in value:
            if not re.fullmatch(ARTIFACT_ID_PATTERN, artifact_id):
                raise ValueError("Invalid artifact identifier format")
        return value


class ToolRequestCreate(StrictModel):
    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,49}$")
    parameters: dict[str, Any] = Field(default_factory=dict)
    input_artifact_ids: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("input_artifact_ids")
    @classmethod
    def _validate_artifact_ids(cls, value: list[str]) -> list[str]:
        import re

        for artifact_id in value:
            if not re.fullmatch(ARTIFACT_ID_PATTERN, artifact_id):
                raise ValueError("Invalid artifact identifier format")
        return value


class ApprovalDecisionRequest(StrictModel):
    decision: Literal["APPROVE", "DENY"]
    note: str | None = Field(default=None, max_length=500)


class AgentStatusUpdate(StrictModel):
    is_active: bool


# ---- Tool parameter models (extra="forbid" prevents parameter smuggling) ----

class ReadEmailParams(StrictModel):
    message_id: str = Field(min_length=5, max_length=80)


class SearchDocumentsParams(StrictModel):
    query: str = Field(min_length=1, max_length=200)


class SendEmailParams(StrictModel):
    recipient: str = Field(pattern=EMAIL_PATTERN, max_length=254)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=5000)
    attachment: str | None = Field(default=None, pattern=FILENAME_PATTERN)

    @field_validator("attachment")
    @classmethod
    def _no_traversal(cls, value: str | None) -> str | None:
        if value is not None and ".." in value:
            raise ValueError("Attachment filename may not contain '..'")
        return value


class DeleteFileParams(StrictModel):
    filename: str = Field(pattern=FILENAME_PATTERN)

    @field_validator("filename")
    @classmethod
    def _no_traversal(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("Filename may not contain '..'")
        return value


class CustomerFields(StrictModel):
    email: str | None = Field(default=None, pattern=EMAIL_PATTERN, max_length=254)
    tier: Literal["standard", "silver", "gold"] | None = None
    notes: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "CustomerFields":
        if not self.model_fields_set:
            raise ValueError("At least one editable field is required")
        return self


class UpdateCustomerRecordParams(StrictModel):
    customer_id: str = Field(pattern=r"^cust_[0-9]{3}$")
    fields: CustomerFields


class RunCodeParams(StrictModel):
    code: str = Field(min_length=1, max_length=5000)
