"""Enrichment orchestration service (§6, §7.2).

Given an alert's entities, decides *which* enrichments are worth calling
(selective tool use — don't call VirusTotal on an alert with no hash/IP,
for instance) rather than always calling everything. This selection logic
here is the basic entity-presence version; the Enrichment/Threat-Intel
Agent (Phase 6, §7.2) will layer smarter, LLM-driven selection on top of
these same lookups exposed as agent tools.

Every lookup path is: check cache -> (cache hit: use it) -> (cache miss:
call the source client, which internally handles the mock-vs-real
decision per §12) -> cache the fresh result -> persist an EnrichmentResult
row. The cache-check always happens first, regardless of whether the
underlying client would use a real key or mock data — this is what
protects real API rate limits once keys are configured (see PROGRESS.md
Phase 4 for the confirmation of this design).
"""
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
from app.models.alert import Alert
from app.models.enrichment_result import EnrichmentResult
from app.models.enums import EnrichmentSource


class EnrichmentService:
    def __init__(
        self,
        vt_client: VirusTotalClient | None = None,
        abuseipdb_client: AbuseIPDBClient | None = None,
        otx_client: OTXClient | None = None,
        geoip_client: GeoIPClient | None = None,
    ):
        self.vt_client = vt_client or VirusTotalClient()
        self.abuseipdb_client = abuseipdb_client or AbuseIPDBClient()
        self.otx_client = otx_client or OTXClient()
        self.geoip_client = geoip_client or GeoIPClient()

    async def _cached_lookup(self, source: str, indicator_type: str, indicator: str, fetch_fn) -> dict:
        cached = await cache.get_cached(source, indicator_type, indicator)
        if cached is not None:
            return cached
        fresh = await fetch_fn(indicator)
        await cache.set_cached(source, indicator_type, indicator, fresh, settings.enrichment_cache_ttl_seconds)
        return fresh

    async def enrich_alert(self, alert: Alert, session: AsyncSession) -> list[EnrichmentResult]:
        """Selectively enriches an alert based on which entities are
        present, persists one EnrichmentResult per successful lookup, and
        returns the created rows."""
        entities = alert.entities or {}
        ips = entities.get("ips", [])
        hashes = entities.get("hashes", [])

        results: list[EnrichmentResult] = []

        # Hashes -> VirusTotal only (no point calling an IP-reputation
        # source on a hash, or vice versa).
        for file_hash in hashes:
            raw = await self._cached_lookup(
                EnrichmentSource.VIRUSTOTAL.value, "hash", file_hash, self.vt_client.lookup_hash
            )
            result = EnrichmentResult(
                alert_id=alert.id,
                source=EnrichmentSource.VIRUSTOTAL,
                raw_response=raw,
                risk_score=vt_risk_score(raw),
                ttl_seconds=settings.enrichment_cache_ttl_seconds,
            )
            results.append(result)

        # IPs -> AbuseIPDB + VirusTotal (IP reputation) + GeoIP. OTX is
        # queried for IPs too since pulse/IOC lookups apply to network
        # indicators as well as file hashes.
        for ip in ips:
            raw_abuse = await self._cached_lookup(
                EnrichmentSource.ABUSEIPDB.value, "ip", ip, self.abuseipdb_client.lookup_ip
            )
            results.append(
                EnrichmentResult(
                    alert_id=alert.id,
                    source=EnrichmentSource.ABUSEIPDB,
                    raw_response=raw_abuse,
                    risk_score=abuseipdb_risk_score(raw_abuse),
                    ttl_seconds=settings.enrichment_cache_ttl_seconds,
                )
            )

            raw_otx = await self._cached_lookup(EnrichmentSource.OTX.value, "ip", ip, self.otx_client.lookup_ip)
            results.append(
                EnrichmentResult(
                    alert_id=alert.id,
                    source=EnrichmentSource.OTX,
                    raw_response=raw_otx,
                    risk_score=otx_risk_score(raw_otx),
                    ttl_seconds=settings.enrichment_cache_ttl_seconds,
                )
            )

            raw_geoip = await self._cached_lookup(
                EnrichmentSource.GEOIP.value, "ip", ip, self.geoip_client.lookup_ip
            )
            results.append(
                EnrichmentResult(
                    alert_id=alert.id,
                    source=EnrichmentSource.GEOIP,
                    raw_response=raw_geoip,
                    risk_score=None,  # GeoIP is location context, not a risk signal
                    ttl_seconds=settings.enrichment_cache_ttl_seconds,
                )
            )

        for r in results:
            session.add(r)
        await session.commit()
        for r in results:
            await session.refresh(r)
        return results
