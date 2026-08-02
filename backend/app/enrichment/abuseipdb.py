"""AbuseIPDB integration (§6) — IP abuse confidence score lookups.

Degrades to mock data automatically if ABUSEIPDB_API_KEY is missing or a
REPLACE_ME placeholder (§12).
"""
import structlog

from app.core.config import is_placeholder, settings
from app.enrichment.mock_data import MOCK_ABUSEIPDB_RESPONSE

logger = structlog.get_logger(__name__)

BASE_URL = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBClient:
    def __init__(self, api_key: str | None = None):
        self.api_key = api_key if api_key is not None else settings.abuseipdb_api_key

    async def lookup_ip(self, ip: str) -> dict:
        if is_placeholder(self.api_key):
            logger.warning("abuseipdb_no_api_key", indicator=ip, message="[AbuseIPDB] No API key configured — returning mock enrichment data")
            return MOCK_ABUSEIPDB_RESPONSE
        return await self._real_lookup(ip)

    async def _real_lookup(self, ip: str) -> dict:
        import httpx

        try:
            async with httpx.AsyncClient(
                base_url=BASE_URL, headers={"Key": self.api_key, "Accept": "application/json"}, timeout=10.0
            ) as client:
                resp = await client.get("/check", params={"ipAddress": ip, "maxAgeInDays": 90})
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.error("abuseipdb_lookup_failed", ip=ip, error=str(exc))
            return {"error": str(exc), "mock": False}


def extract_risk_score(abuseipdb_response: dict) -> float | None:
    """AbuseIPDB's own confidence score (0-100) normalized to 0-1."""
    score = abuseipdb_response.get("data", {}).get("abuseConfidenceScore")
    if score is None:
        return None
    return round(score / 100, 4)
