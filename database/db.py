"""Database engine, session handling and schema initialization."""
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
)

TRIGGER_TABLES = {
    "artifacts": ("Artifact", "artifacts"),
    "provenance_sources": ("ProvenanceSource", "provenance_sources"),
    "artifact_lineage": ("ArtifactLineage", "artifact_lineage"),
    "audit_logs": ("AuditLog", "audit_logs"),
}


class Database:
    def __init__(self, database_url: str):
        if not database_url.startswith("sqlite"):
            raise ValueError("This lightweight build supports SQLite database URLs only")
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine: Engine = create_engine(database_url, connect_args=connect_args, future=True)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)

        @event.listens_for(self.engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # pragma: no cover - driver hook
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    def initialize(self) -> None:
        """Create tables and append-only triggers. Safe to call on every startup."""
        from database.models import Base

        Base.metadata.create_all(self.engine)
        with self.engine.begin() as connection:
            for table_name, (_, sql_table) in TRIGGER_TABLES.items():
                connection.execute(text(f"DROP TRIGGER IF EXISTS {table_name}_no_update"))
                connection.execute(text(f"DROP TRIGGER IF EXISTS {table_name}_no_delete"))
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
