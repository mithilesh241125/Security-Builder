"""Shared conflict type for in-memory simulated services.

The mock services model immutable resources. Registering a different object
under an existing key used to silently replace it, which defeats approval
revalidation and provenance. They now reject the conflict instead.
"""
from __future__ import annotations


class MockResourceConflict(RuntimeError):
    """Raised when a resource key already exists with different content."""

    def __init__(self, kind: str, key: str) -> None:
        super().__init__(f"{kind} already exists with different content: {key}")
        self.kind = kind
        self.key = key
