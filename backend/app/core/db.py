"""Async SQLAlchemy engine/session setup.

Uses whatever DATABASE_URL is configured (SQLite via aiosqlite locally in
this no-Docker sandbox, or postgresql+asyncpg:// in a networked environment
— see PROGRESS.md for the Phase 1 deviation writeup). No code here is
Postgres- or SQLite-specific; swapping the URL is sufficient.

For SQLite specifically, every new DBAPI connection is configured with
WAL journal mode + a generous busy_timeout (see `_configure_sqlite_connection`
below) so concurrent readers/writers queue instead of immediately raising
"database is locked" under load. This is a mitigation, not a fix — SQLite
still only allows one writer at a time; see PROGRESS.md (Phase 12 burst-test
addendum) and README.md's Known limitations for what this does and doesn't
solve.
"""
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings

engine = create_async_engine(settings.database_url, echo=False, future=True)

if engine.sync_engine.dialect.name == "sqlite":
    @event.listens_for(engine.sync_engine, "connect")
    def _configure_sqlite_connection(dbapi_connection, connection_record):  # noqa: ANN001
        """Enable WAL mode + a 30s busy_timeout on every new SQLite DBAPI
        connection. WAL lets readers proceed while a writer is mid-transaction
        (instead of the default rollback-journal mode's whole-file lock), and
        busy_timeout makes a blocked writer retry for up to 30s before raising
        `database is locked` instead of failing near-instantly.
        """
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine, class_=AsyncSession, expire_on_commit=False
)


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""


async def get_session() -> AsyncSession:
    """FastAPI dependency: yields an AsyncSession, closed after use."""
    async with AsyncSessionLocal() as session:
        yield session

