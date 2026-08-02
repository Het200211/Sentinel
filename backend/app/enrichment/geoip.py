"""GeoIP lookups (§6, optional). Unlike VirusTotal/AbuseIPDB/OTX, MaxMind
GeoLite2 isn't a REST API — it's a downloadable binary database file
(.mmdb) unlocked by a license key. Since this environment has no license
key AND no bundled/downloaded database file, this integration is
mock-only for now: it always returns realistic mock geolocation data,
clearly logged as such. Swapping to real GeoIP later requires adding the
`geoip2` package and a downloaded GeoLite2-City.mmdb file — the interface
below (`lookup_ip`) is shaped so that swap wouldn't change any caller.
"""
import structlog

from app.enrichment.mock_data import MOCK_GEOIP_RESPONSE

logger = structlog.get_logger(__name__)


class GeoIPClient:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path  # not used yet -- see module docstring

    async def lookup_ip(self, ip: str) -> dict:
        logger.warning(
            "geoip_mock_only",
            indicator=ip,
            message="[GeoIP] No local GeoLite2 database configured — returning mock geolocation data",
        )
        return MOCK_GEOIP_RESPONSE
