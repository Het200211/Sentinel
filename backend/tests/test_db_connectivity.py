"""Phase 1 verification: confirms the backend can actually open a DB
connection and execute a query using the configured DATABASE_URL, and that
the Redis substitute (fakeredis) works the same way a real redis-py client
would. This stands in for a live Postgres/Redis connectivity check in this
sandboxed, no-Docker-Hub-access dev environment (see PROGRESS.md).
"""
import pytest
from sqlalchemy import text

from app.core.db import engine
from app.core.config import settings


@pytest.mark.asyncio
async def test_database_connection_executes_query():
    """Opens a real connection through the configured DATABASE_URL and runs
    a trivial query — proves the async engine/session plumbing works end
    to end, independent of which backend (SQLite locally, Postgres in a
    networked env) is behind DATABASE_URL."""
    async with engine.connect() as conn:
        result = await conn.execute(text("SELECT 1"))
        assert result.scalar() == 1


@pytest.mark.asyncio
async def test_redis_substitute_set_get_roundtrip():
    """Confirms the fakeredis substitute behaves like a real Redis client
    for basic set/get — this is the same API surface enrichment caching
    (§6) will use later."""
    if settings.redis_url == "fakeredis://":
        import fakeredis.aioredis

        client = fakeredis.aioredis.FakeRedis()
    else:
        import redis.asyncio as redis

        client = redis.from_url(settings.redis_url)

    await client.set("sentinel:phase1:check", "ok")
    value = await client.get("sentinel:phase1:check")
    assert value == b"ok"
    await client.aclose()
