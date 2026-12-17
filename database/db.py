"""Database engine, session handling and schema initialization.

SQLite is the only supported backend in this lightweight build. File-backed
databases run in WAL mode so readers and writers do not block each other. The
database also installs append-only triggers for provenance, audit, task-access
and request-state-history tables.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def utcnow() -> datetime:
    """Return current UTC time as a naive datetime (SQLite stores no timezone)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


IMMUTABILITY_TRIGGERS = (
    "artifacts_no_update",
    "artifacts_no_delete",
    "provenance_sources_no_update",
    "provenance_sources_no_delete",
    "artifact_lineage_no_update",
    "artifact_lineage_no_delete",
    "audit_logs_no_update",
    "audit_logs_no_delete",
    "task_artifact_access_no_update",
    "task_artifact_access_no_delete",
    "tool_request_state_transitions_no_update",
    "tool_request_state_transitions_no_delete",
)

TRIGGER_TABLES = {
    "artifacts": "artifacts",
    "provenance_sources": "provenance_sources",
    "artifact_lineage": "artifact_lineage",
    "audit_logs": "audit_logs",
    "task_artifact_access": "task_artifact_access",
    "tool_request_state_transitions": "tool_request_state_transitions",
}

# Columns added after the original schema. SQLite cannot add a column with a
# non-constant default in every version, so all defaults are simple literals.
_ADDED_COLUMNS: dict[str, dict[str, str]] = {
    "tool_requests": {
        "task_id": "VARCHAR(40)",
        "target_snapshot": "JSON NOT NULL DEFAULT '[]'",
    },
    "audit_logs": {
        "request_id": "VARCHAR(80)",
        "client_ip": "VARCHAR(64)",
        "provenance_refs": "JSON NOT NULL DEFAULT '[]'",
        "artifact_ids": "JSON NOT NULL DEFAULT '[]'",
    },
    "tool_request_state_transitions": {
        "integrity": "VARCHAR(64) NOT NULL DEFAULT ''",
    },
}


def _is_file_backed_sqlite(database_url: str) -> bool:
    if not database_url.startswith("sqlite"):
        return False
    if database_url in {"sqlite://", "sqlite:///:memory:"} or database_url.endswith(":memory:"):
        return False
    return True


class Database:
    def __init__(self, database_url: str):
        if not database_url.startswith("sqlite"):
            raise ValueError("This lightweight build supports SQLite database URLs only")
        self.database_url = database_url
        self.file_backed = _is_file_backed_sqlite(database_url)
        connect_args = {"check_same_thread": False}
        self.engine: Engine = create_engine(database_url, connect_args=connect_args, future=True)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)

        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # pragma: no cover - driver hook
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            if self.file_backed:
                # journal_mode is persisted in the database file. Applying it on
                # every connection is harmless and also repairs a file that was
                # previously opened in DELETE mode.
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()

    def initialize(self) -> None:
        """Create tables, migrate additive columns and install integrity triggers."""
        from database.models import Base

        Base.metadata.create_all(self.engine)
        with self.engine.begin() as connection:
            self._add_missing_columns(connection)
            self._install_triggers(connection)

    @staticmethod
    def _add_missing_columns(connection) -> None:
        for table_name, columns in _ADDED_COLUMNS.items():
            existing = {
                row[1]
                for row in connection.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
            }
            if not existing:
                continue
            for column_name, definition in columns.items():
                if column_name not in existing:
                    connection.execute(
                        text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")
                    )

    @staticmethod
    def _install_triggers(connection) -> None:
        for trigger_name in IMMUTABILITY_TRIGGERS:
            connection.execute(text(f"DROP TRIGGER IF EXISTS {trigger_name}"))

        for table_name, sql_table in TRIGGER_TABLES.items():
            connection.execute(
                text(
                    f"CREATE TRIGGER {table_name}_no_update BEFORE UPDATE ON {sql_table} "
                    f"BEGIN SELECT RAISE(ABORT, '{table_name} is append-only'); END"
                )
            )
            connection.execute(
                text(
                    f"CREATE TRIGGER {table_name}_no_delete BEFORE DELETE ON {sql_table} "
                    f"BEGIN SELECT RAISE(ABORT, '{table_name} is append-only'); END"
                )
            )

        # tool_requests needs legitimate status/result transitions. Its core
        # identity and reviewed parameters must never change after submission.
        connection.execute(text("DROP TRIGGER IF EXISTS tool_requests_core_immutable"))
        connection.execute(
            text(
                "CREATE TRIGGER tool_requests_core_immutable "
                "BEFORE UPDATE OF agent_id, tool_name, parameters, input_artifact_ids, target_snapshot "
                "ON tool_requests BEGIN "
                "SELECT RAISE(ABORT, 'tool_requests core fields are immutable'); END"
            )
        )

    def journal_mode(self) -> str:
        """Return the effective SQLite journal mode (useful for health checks/tests)."""
        with self.engine.connect() as connection:
            return str(connection.execute(text("PRAGMA journal_mode")).scalar_one()).lower()

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        self.engine.dispose()
