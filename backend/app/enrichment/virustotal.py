"""VirusTotal integration (§6) — IP and file-hash reputation lookups.

Degrades to mock data automatically if VIRUSTOTAL_API_KEY is missing or a
REPLACE_ME placeholder (§12) — never crashes, never makes a network call
in that case. Cache-checked (§6) before any decision about mock vs. real
is even made, by the caller (see app/enrichment/service.py).
"""
import structlog

from app.core.config import is_placeholder, settings
from app.enrichment.mock_data import MOCK_VIRUSTOTAL_HASH_RESPONSE, MOCK_VIRUSTOTAL_IP_RESPONSE

logger = structlog.get_logger(__name__)

BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalClient:
    def __init__(self, api_key: str | None = None):
        self.api_key = api_key if api_key is not None else settings.virustotal_api_key

    async def lookup_ip(self, ip: str) -> dict:
        if is_placeholder(self.api_key):
            logger.warning("virustotal_no_api_key", indicator=ip, message="[VirusTotal] No API key configured — returning mock enrichment data")
            return MOCK_VIRUSTOTAL_IP_RESPONSE
        return await self._real_lookup(f"/ip_addresses/{ip}")

    async def lookup_hash(self, file_hash: str) -> dict:
        if is_placeholder(self.api_key):
            logger.warning("virustotal_no_api_key", indicator=file_hash, message="[VirusTotal] No API key configured — returning mock enrichment data")
            return MOCK_VIRUSTOTAL_HASH_RESPONSE
        return await self._real_lookup(f"/files/{file_hash}")

    async def _real_lookup(self, path: str) -> dict:
        import httpx

        try:
            async with httpx.AsyncClient(base_url=BASE_URL, headers={"x-apikey": self.api_key}, timeout=10.0) as client:
                resp = await client.get(path)
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:  # noqa: BLE001 - enrichment failures must degrade, not crash the pipeline
            logger.error("virustotal_lookup_failed", path=path, error=str(exc))
            return {"error": str(exc), "mock": False}


def extract_risk_score(vt_response: dict) -> float | None:
    """Rough 0-1 risk score from a VT last_analysis_stats block: fraction
    of engines flagging malicious or suspicious."""
    stats = vt_response.get("data", {}).get("attributes", {}).get("last_analysis_stats")
    if not stats:
        return None
    total = sum(stats.values())
    if total == 0:
        return 0.0
    bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
    return round(bad / total, 4)
