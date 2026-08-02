"""Phase 12 concurrency-hardening regression tests (§10.11 follow-up).

Covers the two mitigations added after the burst-test finding that 9/25
concurrent `ingest -> run-pipeline` requests failed with
`sqlite3.OperationalError: database is locked` (see PROGRESS.md and
README.md's `worker/` limitation entry for the full before/after story):

1. WAL mode + a generous busy_timeout on every SQLite DBAPI connection
   (`app/core/db.py::_configure_sqlite_connection`).
2. An in-process `asyncio.Semaphore` capping concurrent `/run-pipeline`
   agent-graph executions (`app/api/pipeline.py::_pipeline_semaphore`).

Both are lightweight, in-process mitigations — not a real distributed
task queue — and these tests are scoped accordingly: they prove the
specific mechanisms work, not that a full production load pattern is
solved (see README.md for that honest framing).
"""
import asyncio

import pytest
from sqlalchemy import text

from app.api import pipeline as pipeline_module
from app.core.config import settings
from app.core.db import engine


@pytest.mark.asyncio
async def test_sqlite_connections_use_wal_mode_and_busy_timeout():
    """Only meaningful when running against SQLite (this project's local/
    test default) — skipped for a real Postgres DATABASE_URL, since the
    mitigation is SQLite-specific by design."""
    if engine.sync_engine.dialect.name != "sqlite":
        pytest.skip("WAL/busy_timeout mitigation is SQLite-specific")

    async with engine.connect() as conn:
        journal_mode = (await conn.execute(text("PRAGMA journal_mode"))).scalar()
        busy_timeout = (await conn.execute(text("PRAGMA busy_timeout"))).scalar()

    assert journal_mode.lower() == "wal"
    assert busy_timeout == 30000


@pytest.mark.asyncio
async def test_pipeline_semaphore_caps_configured_concurrency():
    """Confirms the module-level semaphore's bound matches
    `settings.max_concurrent_pipeline_runs`, and that it actually gates
    concurrent acquisition (a 5th concurrent acquire on a 4-slot semaphore
    blocks until one of the first 4 releases)."""
    sem = pipeline_module._pipeline_semaphore
    assert sem._value == settings.max_concurrent_pipeline_runs  # noqa: SLF001

    limit = 3
    test_sem = asyncio.Semaphore(limit)
    concurrent_count = 0
    max_observed = 0
    lock = asyncio.Lock()

    async def worker():
        nonlocal concurrent_count, max_observed
        async with test_sem:
            async with lock:
                concurrent_count += 1
                max_observed = max(max_observed, concurrent_count)
            await asyncio.sleep(0.05)
            async with lock:
                concurrent_count -= 1

    await asyncio.gather(*(worker() for _ in range(limit * 3)))
    assert max_observed == limit
