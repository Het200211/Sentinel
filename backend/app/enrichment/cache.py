"""Enrichment result caching (§6). Every lookup checks this cache BEFORE
any decision about mock-vs-real API is made, so repeated lookups for the
same indicator never re-hit a real API within the TTL window — this is
what protects free-tier rate limits once real keys are configured.

Backed by whatever REDIS_URL resolves to (fakeredis in this sandboxed dev
environment, real Redis in a networked one — see PROGRESS.md Phase 1) via
the same client-selection pattern used in tests/test_db_connectivity.py.
"""
import json

from app.core.config import settings

_client = None


def _get_client():
    """Lazily constructs (and memoizes) the Redis/fakeredis client so
    importing this module never opens a connection until actually used."""
    global _client
    if _client is not None:
        return _client

    if settings.redis_url == "fakeredis://":
        import fakeredis.aioredis

        _client = fakeredis.aioredis.FakeRedis()
    else:
        import redis.asyncio as redis

        _client = redis.from_url(settings.redis_url)
    return _client


def cache_key(source: str, indicator_type: str, indicator_value: str) -> str:
    return f"sentinel:enrichment:{source}:{indicator_type}:{indicator_value}"


async def get_cached(source: str, indicator_type: str, indicator_value: str) -> dict | None:
    """Returns the cached enrichment result dict, or None on a cache miss.
    Never raises — a cache backend error is treated as a miss so enrichment
    always has a safe fallback (go fetch fresh data)."""
    try:
        client = _get_client()
        raw = await client.get(cache_key(source, indicator_type, indicator_value))
    except Exception:  # noqa: BLE001 - cache must never break enrichment
        return None
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None


async def set_cached(source: str, indicator_type: str, indicator_value: str, data: dict, ttl_seconds: int) -> None:
    """Stores an enrichment result with a TTL. Never raises — a cache
    write failure should not fail the enrichment call that produced the
    data (the caller already has the fresh result in hand)."""
    try:
        client = _get_client()
        await client.set(
            cache_key(source, indicator_type, indicator_value),
            json.dumps(data, default=str),
            ex=ttl_seconds,
        )
    except Exception:  # noqa: BLE001
        pass
