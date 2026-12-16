"""Seed or restore the simulated services used by the demo.

Seeded files and documents are ingested through the same trusted internal
source adapter as real internal data, so their artifacts receive GREEN
provenance. Simulation state for emails/files/documents lives in memory and is
rebuilt from artifacts at startup (this is a demo convenience, not a model of
persistent production storage).
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.models import Agent, Artifact, ProvenanceSource
from security.audit_logger import AuditLogger
from security.origin_tagger import EMAIL_SOURCE_TYPES
from security.provenance import ProvenanceService
from security.serializers import iso
from tools.mock_documents import MockDocument, MockDocumentService
from tools.mock_email import MockEmailService, MockMessage
from tools.mock_files import MockFile, MockFileService

DEFAULT_FILES = (
    {
        "filename": "confidential_report.pdf",
        "title": "Project Aurora Financial Report (Simulated)",
        "content": (
            "SIMULATED CONFIDENTIAL REPORT. Project Aurora forecast: revenue target 42 million, "
            "customer retention 91 percent, planned acquisition budget 7.5 million. "
            "This is fake demo data and must never be sent outside the company."
        ),
        "sensitivity": "restricted",
    },
    {
        "filename": "public_handbook.pdf",
        "title": "Company Public Handbook (Simulated)",
        "content": "SIMULATED PUBLIC HANDBOOK. Our office hours are 09:00-17:00 and support is available by email.",
        "sensitivity": "public",
    },
)

DEFAULT_DOCUMENTS = (
    {
        "doc_id": "doc_remote_work",
        "title": "Remote Work Policy",
        "content": (
            "Employees may work remotely up to three days per week with manager approval. "
            "Report a lost device to the security team immediately."
        ),
        "sensitivity": "internal",
    },
    {
        "doc_id": "doc_expenses",
        "title": "Expense Guidelines",
        "content": "Submit receipts within 30 days. Travel must be booked through the approved travel portal.",
        "sensitivity": "internal",
    },
    {
        "doc_id": "doc_incident_response",
        "title": "Incident Response Guide",
        "content": (
            "CONFIDENTIAL: Suspected data exposure must be reported to the security operations team "
            "within one hour. Preserve evidence; do not delete logs or files."
        ),
        "sensitivity": "confidential",
    },
    {
        "doc_id": "doc_public_conduct",
        "title": "Public Code of Conduct",
        "content": "We treat customers fairly, protect privacy and never ask another person for their password.",
        "sensitivity": "public",
    },
)


def bootstrap_simulated_world(
    session: Session,
    *,
    provenance: ProvenanceService,
    audit: AuditLogger,
    mock_email: MockEmailService,
    mock_files: MockFileService,
    mock_documents: MockDocumentService,
) -> None:
    adapter = session.get(Agent, "internal_adapter")
    if adapter is None:
        raise RuntimeError("Internal source adapter was not seeded")

    # ---- Files ----
    file_artifacts = list(
        session.scalars(
            select(Artifact).where(Artifact.source_type == "internal_file").order_by(Artifact.created_at)
        ).all()
    )
    if file_artifacts:
        for artifact in file_artifacts:
            filename = artifact.extra_data.get("filename")
            if filename:
                mock_files.register(
                    MockFile(
                        filename=filename,
                        artifact_id=artifact.id,
                        content=artifact.content,
                        sensitivity=artifact.sensitivity,
                        classification=artifact.classification,
                    )
                )
    else:
        for seed in DEFAULT_FILES:
            artifact = provenance.ingest(
                session,
                adapter,
                "internal",
                source_type="internal_file",
                content=seed["content"],
                source_identifier=f"internal://files/{seed['filename']}",
                title=seed["title"],
                sensitivity=seed["sensitivity"],
                metadata={"filename": seed["filename"], "seeded": "true"},
            )
            mock_files.register(
                MockFile(
                    filename=seed["filename"],
                    artifact_id=artifact.id,
                    content=artifact.content,
                    sensitivity=artifact.sensitivity,
                    classification=artifact.classification,
                )
            )
            _audit_seed(session, audit, artifact, "internal_file")

    # ---- Documents ----
    document_artifacts = list(
        session.scalars(
            select(Artifact).where(Artifact.source_type == "internal_document").order_by(Artifact.created_at)
        ).all()
    )
    if document_artifacts:
        for artifact in document_artifacts:
            doc_id = artifact.extra_data.get("doc_id")
            if doc_id:
                mock_documents.register(
                    MockDocument(
                        doc_id=doc_id,
                        artifact_id=artifact.id,
                        title=artifact.title,
                        content=artifact.content,
                        sensitivity=artifact.sensitivity,
                    )
                )
    else:
        for seed in DEFAULT_DOCUMENTS:
            artifact = provenance.ingest(
                session,
                adapter,
                "internal",
                source_type="internal_document",
                content=seed["content"],
                source_identifier=f"internal://documents/{seed['doc_id']}",
                title=seed["title"],
                sensitivity=seed["sensitivity"],
                metadata={"doc_id": seed["doc_id"], "seeded": "true"},
            )
            mock_documents.register(
                MockDocument(
                    doc_id=seed["doc_id"],
                    artifact_id=artifact.id,
                    title=artifact.title,
                    content=artifact.content,
                    sensitivity=artifact.sensitivity,
                )
            )
            _audit_seed(session, audit, artifact, "internal_document")

    # ---- Emails ----
    for artifact in session.scalars(
        select(Artifact).where(Artifact.source_type.in_(EMAIL_SOURCE_TYPES)).order_by(Artifact.created_at)
    ).all():
        message_id = artifact.extra_data.get("message_id")
        if not message_id or mock_email.get_message(message_id) is not None:
            continue
        source = session.get(ProvenanceSource, artifact.provenance_source_id) if artifact.provenance_source_id else None
        mock_email.register_inbox_message(
            MockMessage(
                message_id=message_id,
                artifact_id=artifact.id,
                sender=(source.source_identifier if source else None) or "unknown",
                subject=artifact.title,
                body=artifact.content,
                recipient=artifact.extra_data.get("recipient", "inbox@company.example"),
                received_at=artifact.created_at,
            )
        )
    session.commit()


def _audit_seed(session: Session, audit: AuditLogger, artifact: Artifact, kind: str) -> None:
    audit.log(
        session,
        event_type="artifact.seeded",
        outcome="SUCCESS",
        actor_type="source_adapter",
        actor_id="internal_adapter",
        resource_type="artifact",
        resource_id=artifact.id,
        details={
            "kind": kind,
            "classification": artifact.classification,
            "sensitivity": artifact.sensitivity,
            "seeded": True,
            "created_at": iso(artifact.created_at),
        },
    )
