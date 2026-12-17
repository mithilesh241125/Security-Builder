"""In-memory simulated email service. No real email is ever sent."""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from datetime import datetime

from database.db import utcnow
from tools.conflicts import MockResourceConflict


@dataclass
class MockMessage:
    message_id: str
    artifact_id: str
    sender: str
    subject: str
    body: str
    recipient: str
    received_at: datetime


class MockEmailService:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._inbox: dict[str, MockMessage] = {}
        self._outbox: list[dict] = []

    def register_inbox_message(self, message: MockMessage) -> None:
        with self._lock:
            existing = self._inbox.get(message.message_id)
            if existing is not None and existing != message:
                raise MockResourceConflict("email message", message.message_id)
            self._inbox[message.message_id] = message

    def get_message(self, message_id: str) -> MockMessage | None:
        with self._lock:
            return self._inbox.get(message_id)

    def list_inbox_ids(self) -> list[str]:
        with self._lock:
            return list(self._inbox)

    def send(self, recipient: str, subject: str, body: str, attachment: str | None, agent_id: str) -> dict:
        with self._lock:
            record = {
                "outbox_id": f"out_{uuid.uuid4().hex[:16]}",
                "recipient": recipient,
                "subject": subject,
                "body_preview": body[:120],
                "attachment": attachment,
                "sent_by_agent_id": agent_id,
                "sent_at": utcnow().isoformat() + "Z",
                "simulated": True,
            }
            self._outbox.append(record)
            return dict(record)

    def outbox(self) -> list[dict]:
        with self._lock:
            return [dict(item) for item in self._outbox]

    def clear(self) -> None:
        with self._lock:
            self._inbox.clear()
            self._outbox.clear()
