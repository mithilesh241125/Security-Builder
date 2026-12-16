"""Source-based origin classification.

Classification is decided by trusted gateway code from the ingestion route and
the verified source adapter -- never from an AI agent's claim. RED means
"untrusted provenance", not "confirmed malicious". Confirmed malicious content
is tracked separately and is not set by any current ingestion route.
"""
from __future__ import annotations

GREEN = "GREEN"
RED = "RED"
UNKNOWN = "UNKNOWN"
CLASSIFICATIONS = (GREEN, RED, UNKNOWN)

# Severity order is used only to combine provenance labels of multiple inputs.
CLASSIFICATION_RANK = {GREEN: 0, UNKNOWN: 1, RED: 2}

SENSITIVITY_LEVELS = ("public", "internal", "confidential", "restricted")
SENSITIVITY_RANK = {level: index for index, level in enumerate(SENSITIVITY_LEVELS)}

EXTERNAL_SOURCE_TYPES = ("external_email", "external_web", "external_document")
INTERNAL_SOURCE_TYPES = ("internal_email", "internal_file", "internal_document", "internal_knowledge")
EMAIL_SOURCE_TYPES = ("external_email", "internal_email")
FILE_SOURCE_TYPES = ("internal_file",)
DOCUMENT_SOURCE_TYPES = ("internal_document",)


class OriginTaggingError(ValueError):
    """Raised for an invalid route/source combination or sensitivity value."""


def classify_source(route: str, source_type: str) -> str:
    """Derive provenance solely from the trusted route and its allowed adapter types."""
    if route == "external":
        if source_type not in EXTERNAL_SOURCE_TYPES:
            raise OriginTaggingError("This source type is not accepted by the external ingestion route")
        return RED
    if route == "internal":
        if source_type not in INTERNAL_SOURCE_TYPES:
            raise OriginTaggingError("This source type is not accepted by the internal ingestion route")
        return GREEN
    raise OriginTaggingError("Unknown ingestion route")


def validate_sensitivity(value: str) -> str:
    if value not in SENSITIVITY_RANK:
        raise OriginTaggingError("Unknown sensitivity level")
    return value


def max_classification(values: list[str]) -> str:
    if not values:
        return UNKNOWN
    if any(value not in CLASSIFICATION_RANK for value in values):
        raise OriginTaggingError("Unknown provenance classification")
    return max(values, key=lambda value: CLASSIFICATION_RANK[value])


def max_sensitivity(values: list[str]) -> str:
    if not values:
        return "public"
    for value in values:
        validate_sensitivity(value)
    return max(values, key=lambda value: SENSITIVITY_RANK[value])
