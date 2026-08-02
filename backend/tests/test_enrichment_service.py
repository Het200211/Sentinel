"""Tests for EnrichmentService (§6, §7.2) — selective enrichment based on
which entities are present on an alert, and cache-check-first behavior."""
import pytest

from app.enrichment.service import EnrichmentService
from app.models.alert import Alert
from app.models.enums import EnrichmentSource


def _make_alert(**entities) -> Alert:
    return Alert(
        id="test-alert-enrich-1",
        source="test",
        raw_payload={},
        event_time=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        entities={"ips": [], "hosts": [], "users": [], "hashes": [], **entities},
        mitre_technique_guess=[],
    )


@pytest.mark.asyncio
async def test_enrich_alert_with_only_hash_only_calls_virustotal(isolated_db_sessionmaker):
    alert = _make_alert(hashes=["c" * 64])

    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        service = EnrichmentService()
        results = await service.enrich_alert(alert, session)

    sources = {r.source for r in results}
    assert sources == {EnrichmentSource.VIRUSTOTAL}
    assert len(results) == 1


@pytest.mark.asyncio
async def test_enrich_alert_with_no_relevant_entities_calls_nothing(isolated_db_sessionmaker):
    """A privilege-escalation alert with only a username and no IP/hash
    should trigger zero enrichment calls (§7.2's 'don't call VT on an
    internal privesc alert with no hash' example)."""
    alert = _make_alert(users=["jdoe"])

    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        service = EnrichmentService()
        results = await service.enrich_alert(alert, session)

    assert results == []


@pytest.mark.asyncio
async def test_enrich_alert_with_ip_calls_abuseipdb_otx_and_geoip(isolated_db_sessionmaker):
    alert = _make_alert(ips=["203.0.113.30"])

    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()

        service = EnrichmentService()
        results = await service.enrich_alert(alert, session)

    sources = {r.source for r in results}
    assert sources == {EnrichmentSource.ABUSEIPDB, EnrichmentSource.OTX, EnrichmentSource.GEOIP}


@pytest.mark.asyncio
async def test_enrich_alert_persists_and_is_queryable(isolated_db_sessionmaker):
    from sqlalchemy import select

    from app.models.enrichment_result import EnrichmentResult

    alert = _make_alert(hashes=["d" * 64])

    async with isolated_db_sessionmaker() as session:
        session.add(alert)
        await session.flush()
        service = EnrichmentService()
        await service.enrich_alert(alert, session)

    async with isolated_db_sessionmaker() as session:
        result = await session.execute(select(EnrichmentResult).where(EnrichmentResult.alert_id == alert.id))
        rows = result.scalars().all()

    assert len(rows) == 1
    assert rows[0].source == EnrichmentSource.VIRUSTOTAL
    assert rows[0].risk_score is not None


@pytest.mark.asyncio
async def test_enrich_alert_uses_cache_on_second_call(isolated_db_sessionmaker, monkeypatch):
    """Second enrichment call for the same indicator must hit the cache,
    not the client — this is the rate-limit protection confirmed before
    Phase 4 began."""
    call_count = {"n": 0}

    class CountingVTClient:
        async def lookup_hash(self, file_hash):
            call_count["n"] += 1
            return {"mock": True, "data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 9}}}}

        async def lookup_ip(self, ip):
            return {"mock": True}

    alert1 = _make_alert(hashes=["e" * 64])
    alert1.id = "cache-test-alert-1"
    alert2 = _make_alert(hashes=["e" * 64])
    alert2.id = "cache-test-alert-2"

    async with isolated_db_sessionmaker() as session:
        session.add_all([alert1, alert2])
        await session.flush()

        service = EnrichmentService(vt_client=CountingVTClient())
        await service.enrich_alert(alert1, session)
        await service.enrich_alert(alert2, session)

    assert call_count["n"] == 1  # second call served from cache, not the client
