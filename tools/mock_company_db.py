"""In-memory simulated customer database."""
from __future__ import annotations

import copy
import threading
from typing import Any


class MockCompanyDB:
    EDITABLE_FIELDS = ("email", "tier", "notes")

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._customers: dict[str, dict[str, Any]] = {
            "cust_001": {
                "customer_id": "cust_001",
                "name": "Alice Internal",
                "email": "alice@company.example",
                "tier": "gold",
                "notes": "Renewal scheduled for next quarter.",
            },
            "cust_002": {
                "customer_id": "cust_002",
                "name": "Bob External",
                "email": "bob@partner.example",
                "tier": "standard",
                "notes": "New customer onboarding.",
            },
        }

    def get_customer(self, customer_id: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._customers.get(customer_id)
            return copy.deepcopy(record) if record else None

    def update_customer(self, customer_id: str, fields: dict[str, str]) -> dict[str, Any] | None:
        with self._lock:
            record = self._customers.get(customer_id)
            if record is None:
                return None
            for key, value in fields.items():
                if key not in self.EDITABLE_FIELDS:
                    raise ValueError(f"Field '{key}' is not editable")
                record[key] = value
            return copy.deepcopy(record)
