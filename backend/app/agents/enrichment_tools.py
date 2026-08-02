"""Tool implementations for the Enrichment/Threat-Intel Agent (§7.2).

Each tool wraps the same cache-check-first lookup path built in Phase 4
(`app/enrichment/service.py`/`cache.py`) so this agent never bypasses the
TTL cache, regardless of whether the underlying client is running against
a real key or §12 mock data. Every successful lookup also persists an
`EnrichmentResult` row (same schema/table used by the Phase 4 bulk
`EnrichmentService.enrich_alert`), so the "glass box" trace and the
Alerts UI both see real enrichment history, not agent-only bookkeeping.

Selective tool use (§7.2) is *not* enforced here — these are just the raw
tool implementations Claude (or the mock brain) can choose to call. The
actual "don't call VirusTotal on an alert with no hash" selection logic
lives in the calling agent (`enrichment_agent.py`), matching how a real
Claude tool-use loop would only invoke the tools it decides are relevant.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.enrichment import cache
from app.enrichment.abuseipdb import AbuseIPDBClient
from app.enrichment.abuseipdb import extract_risk_score as abuseipdb_risk_score
from app.enrichment.geoip import GeoIPClient
from app.enrichment.otx import OTXClient
from app.enrichment.otx import extract_risk_score as otx_risk_score
from app.enrichment.virustotal import VirusTotalClient
from app.enrichment.virustotal import extract_risk_score as vt_risk_score
from app.models.enrichment_result import EnrichmentResult
from app.models.enums import EnrichmentSource

ENRICHMENT_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "virustotal_lookup",
        "description": (
            "Look up a file hash or IP's reputation on VirusTotal. Only "
            "useful when the alert actually contains a hash or IP — don't "
            "call this speculatively."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "indicator": {"type": "string"},
                "indicator_type": {"type": "string", "enum": ["hash", "ip"]},
            },
            "required": ["indicator", "indicator_type"],
        },
    },
    {
        "name": "abuseipdb_lookup",
        "description": "Look up an IP's abuse-report reputation on AbuseIPDB. IPs only.",
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        },
    },
    {
        "name": "otx_lookup",
        "description": (
            "Look up an indicator (IP or hash) against AlienVault OTX pulses "
            "for known threat-actor/campaign association."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "indicator": {"type": "string"},
                "indicator_type": {"type": "string", "enum": ["hash", "ip"]},
            },
            "required": ["indicator", "indicator_type"],
        },
    },
    {
        "name": "geoip_lookup",
        "description": (
            "Get geolocation context (country, ASN) for an IP. This is "
            "location context, not a risk signal by itself — useful for "
            "spotting impossible-travel or unexpected-geography patterns."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        },
    },
]


async def _cached_lookup(source: str, indicator_type: str, indicator: str, fetch_fn) -> dict:
    cached = await cache.get_cached(source, indicator_type, indicator)
    if cached is not None:
        return cached
    fresh = await fetch_fn(indicator)
    await cache.set_cached(source, indicator_type, indicator, fresh, settings.enrichment_cache_ttl_seconds)
    return fresh


async def _persist(alert_id: str, source: EnrichmentSource, raw: dict, risk_score: float | None, session: AsyncSession) -> None:
    result = EnrichmentResult(
        alert_id=alert_id,
        source=source,
        raw_response=raw,
        risk_score=risk_score,
        ttl_seconds=settings.enrichment_cache_ttl_seconds,
    )
    session.add(result)
    await session.flush()


async def virustotal_lookup(
    indicator: str, indicator_type: str, alert_id: str, session: AsyncSession, client: VirusTotalClient | None = None
) -> dict[str, Any]:
    client = client or VirusTotalClient()
    fetch_fn = client.lookup_hash if indicator_type == "hash" else client.lookup_ip
    raw = await _cached_lookup(EnrichmentSource.VIRUSTOTAL.value, indicator_type, indicator, fetch_fn)
    risk = vt_risk_score(raw)
    await _persist(alert_id, EnrichmentSource.VIRUSTOTAL, raw, risk, session)
    return {"indicator": indicator, "indicator_type": indicator_type, "source": "virustotal", "risk_score": risk, "raw": raw}


async def abuseipdb_lookup(
    ip: str, alert_id: str, session: AsyncSession, client: AbuseIPDBClient | None = None
) -> dict[str, Any]:
    client = client or AbuseIPDBClient()
    raw = await _cached_lookup(EnrichmentSource.ABUSEIPDB.value, "ip", ip, client.lookup_ip)
    risk = abuseipdb_risk_score(raw)
    await _persist(alert_id, EnrichmentSource.ABUSEIPDB, raw, risk, session)
    return {"indicator": ip, "indicator_type": "ip", "source": "abuseipdb", "risk_score": risk, "raw": raw}


async def otx_lookup(
    indicator: str, indicator_type: str, alert_id: str, session: AsyncSession, client: OTXClient | None = None
) -> dict[str, Any]:
    client = client or OTXClient()
    fetch_fn = client.lookup_hash if indicator_type == "hash" else client.lookup_ip
    raw = await _cached_lookup(EnrichmentSource.OTX.value, indicator_type, indicator, fetch_fn)
    risk = otx_risk_score(raw)
    await _persist(alert_id, EnrichmentSource.OTX, raw, risk, session)
    return {"indicator": indicator, "indicator_type": indicator_type, "source": "otx", "risk_score": risk, "raw": raw}


async def geoip_lookup(
    ip: str, alert_id: str, session: AsyncSession, client: GeoIPClient | None = None
) -> dict[str, Any]:
    client = client or GeoIPClient()
    raw = await _cached_lookup(EnrichmentSource.GEOIP.value, "ip", ip, client.lookup_ip)
    # GeoIP is location context, not a risk signal — same convention as
    # the Phase 4 bulk EnrichmentService.
    await _persist(alert_id, EnrichmentSource.GEOIP, raw, None, session)
    return {"indicator": ip, "indicator_type": "ip", "source": "geoip", "risk_score": None, "raw": raw}


def make_execute_tool(alert_id: str):
    """Binds `alert_id` (needed for EnrichmentResult persistence but not
    part of the Anthropic tool schema, since the model shouldn't need to
    pass an internal DB id) into a dispatcher matching the `ToolExecutor`
    signature expected by `AgentLLMClient.run_tool_loop`.
    """

    async def execute_tool(tool_name: str, tool_input: dict[str, Any], session: AsyncSession) -> dict[str, Any]:
        if tool_name == "virustotal_lookup":
            return await virustotal_lookup(tool_input["indicator"], tool_input["indicator_type"], alert_id, session)
        if tool_name == "abuseipdb_lookup":
            return await abuseipdb_lookup(tool_input["ip"], alert_id, session)
        if tool_name == "otx_lookup":
            return await otx_lookup(tool_input["indicator"], tool_input["indicator_type"], alert_id, session)
        if tool_name == "geoip_lookup":
            return await geoip_lookup(tool_input["ip"], alert_id, session)
        raise ValueError(f"Unknown tool: {tool_name}")

    return execute_tool
