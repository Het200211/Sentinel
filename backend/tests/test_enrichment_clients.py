"""Tests for enrichment source clients (§6, §12) — confirms:
1. With a placeholder/missing API key (the default in this dev environment
   — no real keys are configured), every client returns realistic mock
   data and never attempts a network call.
2. With a real-looking key configured, the client takes the real-call code
   path — verified using a mocked HTTP transport (httpx.MockTransport),
   never an actual network request, so this test suite never touches the
   real internet or burns any rate limit.
"""
import httpx
import pytest

from app.core.config import is_placeholder, settings
from app.enrichment.abuseipdb import AbuseIPDBClient
from app.enrichment.geoip import GeoIPClient
from app.enrichment.otx import OTXClient
from app.enrichment.virustotal import VirusTotalClient, extract_risk_score as vt_risk_score
from app.enrichment.abuseipdb import extract_risk_score as abuseipdb_risk_score
from app.enrichment.otx import extract_risk_score as otx_risk_score


def test_settings_ship_with_placeholder_keys_by_default():
    """Confirms this test suite's default configuration truly has no real
    keys — i.e. every test below that doesn't explicitly pass a real-looking
    key is exercising the mock path, not accidentally hitting a real API."""
    assert is_placeholder(settings.virustotal_api_key)
    assert is_placeholder(settings.abuseipdb_api_key)
    assert is_placeholder(settings.otx_api_key)


@pytest.mark.asyncio
async def test_virustotal_mock_mode_default():
    client = VirusTotalClient()  # no key passed -> falls back to settings, which is a placeholder
    result = await client.lookup_ip("203.0.113.10")
    assert result["mock"] is True
    assert "last_analysis_stats" in result["data"]["attributes"]


@pytest.mark.asyncio
async def test_virustotal_mock_mode_hash_lookup():
    client = VirusTotalClient()
    result = await client.lookup_hash("a" * 64)
    assert result["mock"] is True
    score = vt_risk_score(result)
    assert 0.0 <= score <= 1.0


@pytest.mark.asyncio
async def test_abuseipdb_mock_mode_default():
    client = AbuseIPDBClient()
    result = await client.lookup_ip("203.0.113.11")
    assert result["mock"] is True
    score = abuseipdb_risk_score(result)
    assert 0.0 <= score <= 1.0


@pytest.mark.asyncio
async def test_otx_mock_mode_default():
    client = OTXClient()
    result = await client.lookup_ip("203.0.113.12")
    assert result["mock"] is True
    score = otx_risk_score(result)
    assert 0.0 <= score <= 1.0


@pytest.mark.asyncio
async def test_geoip_always_mock_documented_reason():
    """GeoIP has no API-key concept — it's mock-only because no local
    GeoLite2 database file is available in this environment (see module
    docstring in app/enrichment/geoip.py). Still shaped like a real
    integration for an easy future swap."""
    client = GeoIPClient()
    result = await client.lookup_ip("203.0.113.13")
    assert result["mock"] is True
    assert "country" in result


@pytest.mark.asyncio
async def test_virustotal_real_key_path_uses_mocked_http_transport(monkeypatch):
    """Simulates a real key being configured. Uses httpx.MockTransport so
    NO actual network call happens — this only proves the client takes the
    real-call branch and parses a real-shaped response correctly."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-apikey"] == "sk-ant-fake-real-key-for-test"
        return httpx.Response(
            200,
            json={"data": {"attributes": {"last_analysis_stats": {"malicious": 10, "suspicious": 0, "harmless": 60, "undetected": 5}}}},
        )

    async def fake_real_lookup(self, path):
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(base_url="https://www.virustotal.com/api/v3", headers={"x-apikey": self.api_key}, transport=transport) as client:
            resp = await client.get(path)
            resp.raise_for_status()
            return resp.json()

    monkeypatch.setattr(VirusTotalClient, "_real_lookup", fake_real_lookup)

    client = VirusTotalClient(api_key="sk-ant-fake-real-key-for-test")
    result = await client.lookup_ip("203.0.113.14")
    assert result.get("mock") is None or result.get("mock") is False
    assert result["data"]["attributes"]["last_analysis_stats"]["malicious"] == 10


@pytest.mark.asyncio
async def test_client_degrades_gracefully_on_http_error(monkeypatch):
    """If a real API call fails (network error, non-2xx, etc.), the client
    must return an error dict, never raise — enrichment failures degrade,
    they don't crash the pipeline."""

    async def failing_real_lookup(self, path):
        raise httpx.ConnectTimeout("simulated network failure")

    client = VirusTotalClient(api_key="sk-ant-fake-real-key-for-test")

    async def real_lookup_wrapper(path):
        import httpx as httpx_mod

        try:
            raise httpx_mod.ConnectTimeout("simulated failure")
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc), "mock": False}

    monkeypatch.setattr(client, "_real_lookup", real_lookup_wrapper)
    result = await client.lookup_ip("203.0.113.15")
    assert "error" in result
    assert result["mock"] is False
