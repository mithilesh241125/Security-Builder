"""In-memory simulated document search service."""
from __future__ import annotations

import threading
from dataclasses import dataclass

from security.origin_tagger import SENSITIVITY_RANK
from tools.conflicts import MockResourceConflict


@dataclass
class MockDocument:
    doc_id: str
    artifact_id: str
    title: str
    content: str
    sensitivity: str


class MockDocumentService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._documents: dict[str, MockDocument] = {}

    def register(self, document: MockDocument) -> None:
        with self._lock:
            existing = self._documents.get(document.doc_id)
            if existing is not None and existing != document:
                raise MockResourceConflict("document", document.doc_id)
            self._documents[document.doc_id] = document

    def all_documents(self) -> list[MockDocument]:
        with self._lock:
            return list(self._documents.values())

    def search(self, query: str, agent_clearance: str, limit: int = 5) -> list[MockDocument]:
        terms = [term for term in query.casefold().split() if term]
        clearance_rank = SENSITIVITY_RANK.get(agent_clearance, -1)
        matches: list[MockDocument] = []
        with self._lock:
            for document in self._documents.values():
                if clearance_rank < SENSITIVITY_RANK.get(document.sensitivity, 99):
                    continue
                haystack = f"{document.title} {document.content}".casefold()
                if terms and all(term in haystack for term in terms):
                    matches.append(document)
                    if len(matches) >= limit:
                        break
        return matches
