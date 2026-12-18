"""In-memory simulated file service. No real files are read, written or deleted."""
from __future__ import annotations

import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from tools.conflicts import MockResourceConflict


@dataclass
class MockFile:
    filename: str
    artifact_id: str
    content: str
    sensitivity: str
    classification: str


class MockFileService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._files: dict[str, MockFile] = {}

    @staticmethod
    def _key(filename: str) -> str:
        return filename.casefold()

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the registry lock across a verify-then-act sequence.

        The executor uses this so a concurrent ``replace()``/``delete()``
        cannot slip between verifying the approved artifact and using it.
        """
        with self._lock:
            yield

    def register(self, mock_file: MockFile) -> None:
        with self._lock:
            key = self._key(mock_file.filename)
            existing = self._files.get(key)
            if existing is not None and existing != mock_file:
                raise MockResourceConflict("file", mock_file.filename)
            self._files[key] = mock_file

    def replace(self, mock_file: MockFile) -> MockFile | None:
        """Simulate an out-of-band overwrite: same filename now maps to new content."""
        with self._lock:
            key = self._key(mock_file.filename)
            previous = self._files.get(key)
            self._files[key] = mock_file
            return previous

    def get_by_filename(self, filename: str) -> MockFile | None:
        with self._lock:
            return self._files.get(self._key(filename))

    def delete(self, filename: str) -> MockFile | None:
        with self._lock:
            return self._files.pop(self._key(filename), None)

    def list_files(self) -> list[MockFile]:
        with self._lock:
            return list(self._files.values())
