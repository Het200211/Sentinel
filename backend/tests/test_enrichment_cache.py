"""Tests for the enrichment cache layer (§6). Confirms cache-check-first
behavior and TTL expiry, using the fakeredis substitute (see PROGRESS.md
Phase 1 for why fakeredis stands in for real Redis in this environment).
"""
import asyncio

import pytest

from app.enrichment import cache


@pytest.mark.asyncio
async def test_cache_miss_returns_none():
    result = await cache.get_cached("virustotal", "ip", "203.0.113.250")
    assert result is None


@pytest.mark.asyncio
async def test_cache_set_then_get_roundtrip():
    data = {"mock": True, "risk": "high"}
    await cache.set_cached("virustotal", "ip", "203.0.113.251", data, ttl_seconds=60)
    result = await cache.get_cached("virustotal", "ip", "203.0.113.251")
    assert result == data


@pytest.mark.asyncio
async def test_cache_respects_ttl_expiry():
    data = {"mock": True}
    await cache.set_cached("abuseipdb", "ip", "203.0.113.252", data, ttl_seconds=1)
    assert await cache.get_cached("abuseipdb", "ip", "203.0.113.252") == data
    await asyncio.sleep(1.5)
    assert await cache.get_cached("abuseipdb", "ip", "203.0.113.252") is None


@pytest.mark.asyncio
async def test_cache_keys_are_isolated_per_source_and_indicator():
    await cache.set_cached("virustotal", "ip", "203.0.113.253", {"source": "vt"}, ttl_seconds=60)
    await cache.set_cached("abuseipdb", "ip", "203.0.113.253", {"source": "abuseipdb"}, ttl_seconds=60)
    vt_result = await cache.get_cached("virustotal", "ip", "203.0.113.253")
    abuse_result = await cache.get_cached("abuseipdb", "ip", "203.0.113.253")
    assert vt_result["source"] == "vt"
    assert abuse_result["source"] == "abuseipdb"
