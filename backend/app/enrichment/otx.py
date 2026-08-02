"""AlienVault OTX integration (§6) — pulse/IOC lookups.

Degrades to mock data automatically if OTX_API_KEY is missing or a
REPLACE_ME placeholder (§12).
"""
import structlog

from app.core.config import is_placeholder, settings
from app.enrichment.mock_data import MOCK_OTX_RESPONSE

logger = structlog.get_logger(__name__)

BASE_URL = "https://otx.alienvault.com/api/v1"


class OTXClient:
    def __init__(self, api_key: str | None = None):
        self.api_key = api_key if api_key is not None else settings.otx_api_key

    async def lookup_ip(self, ip: str) -> dict:
        return await self._lookup("IPv4", ip)

    async def lookup_hash(self, file_hash: str) -> dict:
        return await self._lookup("file", file_hash)

    async def _lookup(self, indicator_type: str, indicator: str) -> dict:
        if is_placeholder(self.api_key):
            logger.warning(
                "otx_no_api_key", indicator=indicator, message="[OTX] No API key configured — returning mock enrichment data"
            )
            return MOCK_OTX_RESPONSE
        return await self._real_lookup(indicator_type, indicator)

    async def _real_lookup(self, indicator_type: str, indicator: str) -> dict:
        import httpx

        try:
            async with httpx.AsyncClient(
                base_url=BASE_URL, headers={"X-OTX-API-KEY": self.api_key}, timeout=10.0
            ) as client:
                resp = await client.get(f"/indicators/{indicator_type}/{indicator}/general")
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.error("otx_lookup_failed", indicator=indicator, error=str(exc))
            return {"error": str(exc), "mock": False}


def extract_risk_score(otx_response: dict) -> float | None:
    """Rough 0-1 risk score from OTX pulse count (more pulses referencing
    an indicator == more corroborated as malicious). Caps at 10 pulses."""
    pulse_count = otx_response.get("pulse_info", {}).get("count")
    if pulse_count is None:
        return None
    return round(min(pulse_count, 10) / 10, 4)
