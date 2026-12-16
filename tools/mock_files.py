"""In-memory simulated file service. No real files are read, written or deleted."""
from __future__ import annotations

import threading
from dataclasses import dataclass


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

    def register(self, mock_file: MockFile) -> None:
        with self._lock:
            self._files[self._key(mock_file.filename)] = mock_file

    def get_by_filename(self, filename: str) -> MockFile | None:
        with self._lock:
            return self._files.get(self._key(filename))

    def delete(self, filename: str) -> MockFile | None:
        with self._lock:
            return self._files.pop(self._key(filename), None)

    def list_files(self) -> list[MockFile]:
        with self._lock:
            return list(self._files.values())
