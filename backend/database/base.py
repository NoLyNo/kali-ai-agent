"""Database engine and session management (SQLite WAL dev, PostgreSQL prod)."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from backend.core.config import DATA_DIR, get_settings
from backend.database.models import Base

_engine = None
_SessionLocal: sessionmaker[Session] | None = None


def init_db() -> None:
    global _engine, _SessionLocal
    settings = get_settings()
    url = settings.database_url
    if url.startswith("sqlite:"):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
    _engine = create_engine(
        url,
        connect_args={"check_same_thread": False, "timeout": 30} if url.startswith("sqlite:") else {},
        pool_pre_ping=True,
        future=True,
    )
    if url.startswith("sqlite:"):
        @event.listens_for(_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.close()

    # A database already managed by Alembic must NEVER be altered by create_all:
    # that silently diverges from the migration history. Fresh/dev databases are
    # created directly; managed ones are upgraded with scripts/migrate_db.py.
    from sqlalchemy import inspect

    if "alembic_version" in inspect(_engine).get_table_names():
        from backend.core.logging import get_logger

        get_logger("database").info("schema_managed_by_alembic", extra={"event": "startup"})
        _warn_if_schema_outdated(_engine)
    else:
        Base.metadata.create_all(_engine)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _warn_if_schema_outdated(engine) -> None:
    """Log a clear warning when the database revision is behind the migrations head.

    Diagnostic only: it never blocks startup nor modifies the schema.
    """
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory
        from sqlalchemy import text

        from backend.core.config import PROJECT_ROOT
        from backend.core.logging import get_logger

        head = ScriptDirectory.from_config(Config(str(PROJECT_ROOT / "alembic.ini"))).get_current_head()
        with engine.connect() as connection:
            current = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
        if head and current != head:
            get_logger("database").warning(
                "database_schema_outdated",
                extra={
                    "event": "startup",
                    "current": current,
                    "head": head,
                    "hint": "Exécutez: python scripts/migrate_db.py",
                },
            )
    except Exception:  # noqa: BLE001 - a diagnostic must never break startup
        return


def get_engine():
    if _engine is None:
        init_db()
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    if _SessionLocal is None:
        init_db()
    assert _SessionLocal is not None
    return _SessionLocal


def get_db() -> Generator[Session, None, None]:
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()


def reset_db() -> None:
    """Testing helper: dispose and reinitialise engine."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None
