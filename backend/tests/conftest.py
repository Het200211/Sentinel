"""Shared pytest fixtures for the backend test suite.

Forces DATABASE_URL to an isolated temp SQLite file *before* any app module
is imported, so tests never touch the real dev DB (sentinel_dev.db) or leak
state between runs. Creates the schema fresh for each test session via
SQLAlchemy metadata (equivalent to running Alembic migrations, but faster
for tests) and tears the file down afterwards.
"""
import os
import shutil
import tempfile

import pytest
import pytest_asyncio

_tmp_db_fd, _tmp_db_path = tempfile.mkstemp(suffix=".db")
os.close(_tmp_db_fd)
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_tmp_db_path}"
os.environ["REDIS_URL"] = "fakeredis://"
# Isolated Chroma persist dir so tests never touch the real dev
# chroma_data/ directory or leak state across test runs.
_tmp_chroma_dir = tempfile.mkdtemp(prefix="chroma_test_")
os.environ["CHROMA_PERSIST_DIR"] = _tmp_chroma_dir
# Force placeholder LLM/enrichment keys for the whole test session so the
# suite always exercises the deterministic mock-brain path (§12) and never
# fires real network calls/spends real tokens, regardless of what real
# credentials happen to be present in a developer's local .env. Tests that
# specifically want to exercise the real-Anthropic-path (via
# httpx.MockTransport) construct their own `Settings(anthropic_api_key=...)`
# instance explicitly and are unaffected by this.
os.environ["ANTHROPIC_API_KEY"] = "sk-ant-REPLACE_ME"
os.environ["ANTHROPIC_FOUNDRY_RESOURCE"] = ""
os.environ["VIRUSTOTAL_API_KEY"] = "REPLACE_ME"
os.environ["ABUSEIPDB_API_KEY"] = "REPLACE_ME"
os.environ["OTX_API_KEY"] = "REPLACE_ME"
os.environ["MAXMIND_GEOLITE_LICENSE_KEY"] = "REPLACE_ME"

from httpx import ASGITransport, AsyncClient  # noqa: E402

from app.core.db import Base, engine  # noqa: E402
import app.models  # noqa: E402,F401
from app.main import app  # noqa: E402


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _create_schema():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    os.remove(_tmp_db_path)
    shutil.rmtree(_tmp_chroma_dir, ignore_errors=True)


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def isolated_db_sessionmaker():
    """Function-scoped, fully isolated SQLite DB (separate temp file +
    engine + schema) for tests that need to control the *entire* contents
    of a table themselves — e.g. the audit-log hash-chain tests, where
    `sequence` has a table-wide UNIQUE constraint and would otherwise
    collide with unrelated entries written by other tests sharing the
    session-scoped `_create_schema` database.
    """
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    isolated_engine = create_async_engine(f"sqlite+aiosqlite:///{path}", future=True)
    isolated_sessionmaker = async_sessionmaker(bind=isolated_engine, expire_on_commit=False)

    async with isolated_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    yield isolated_sessionmaker

    await isolated_engine.dispose()
    os.remove(path)
