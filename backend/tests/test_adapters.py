"""Tests for source-format adapters (§5, §10.3) — normalization from
Elastic ECS, Splunk CIM, and arbitrary/unknown JSON into canonical Alert
fields."""
from datetime import datetime

from app.ingestion.adapters import ElasticECSAdapter, GenericJSONAdapter, SplunkCIMAdapter, get_adapter


def test_elastic_ecs_adapter_extracts_entities():
    adapter = ElasticECSAdapter()
    raw = {
        "@timestamp": "2026-07-08T10:00:00+00:00",
        "event": {"category": ["authentication"], "severity": "medium"},
        "source": {"ip": "203.0.113.5"},
        "destination": {"ip": "10.0.0.5"},
        "host": {"name": "web-01"},
        "user": {"name": "jdoe"},
        "file": {"hash": {"sha256": "a" * 64}},
        "sentinel": {"category": "brute_force"},
    }
    normalized = adapter.normalize(raw)
    assert normalized["source"] == "elastic_ecs"
    assert normalized["entities"]["ips"] == ["203.0.113.5", "10.0.0.5"]
    assert normalized["entities"]["hosts"] == ["web-01"]
    assert normalized["entities"]["users"] == ["jdoe"]
    assert normalized["entities"]["hashes"] == ["a" * 64]
    assert normalized["severity_raw"] == "medium"
    assert normalized["mitre_technique_guess"] == ["T1110"]
    assert isinstance(normalized["event_time"], datetime)
    assert normalized["raw_payload"] == raw  # preserved verbatim for audit (§8)


def test_elastic_ecs_adapter_handles_missing_fields_gracefully():
    """Malformed/sparse payload must never raise — degrade to empty entities."""
    adapter = ElasticECSAdapter()
    normalized = adapter.normalize({"unexpected": "shape"})
    assert normalized["entities"] == {"ips": [], "hosts": [], "users": [], "hashes": []}
    assert normalized["severity_raw"] is None
    assert normalized["mitre_technique_guess"] == []
    assert isinstance(normalized["event_time"], datetime)


def test_elastic_ecs_adapter_handles_wrong_types_gracefully():
    """Fields that are the wrong type (e.g. 'host' is a string, not a
    dict) must not crash normalization."""
    adapter = ElasticECSAdapter()
    normalized = adapter.normalize({"host": "not-a-dict", "user": 12345, "@timestamp": "not-a-date"})
    assert normalized["entities"]["hosts"] == []
    assert isinstance(normalized["event_time"], datetime)


def test_splunk_cim_adapter_extracts_entities():
    adapter = SplunkCIMAdapter()
    raw = {
        "_time": 1751970000,
        "src_ip": "203.0.113.9",
        "dest_ip": "10.0.0.9",
        "dest_host": "db-primary",
        "user": "asmith",
        "file_hash": "b" * 64,
        "sentinel_category": "malware_edr",
        "severity": "high",
    }
    normalized = adapter.normalize(raw)
    assert normalized["source"] == "splunk_cim"
    assert normalized["entities"]["ips"] == ["203.0.113.9", "10.0.0.9"]
    assert normalized["entities"]["hosts"] == ["db-primary"]
    assert normalized["entities"]["users"] == ["asmith"]
    assert normalized["severity_raw"] == "high"
    assert normalized["mitre_technique_guess"] == ["T1059.001", "T1218"]


def test_splunk_cim_adapter_handles_missing_time():
    adapter = SplunkCIMAdapter()
    normalized = adapter.normalize({"user": "jdoe"})
    assert isinstance(normalized["event_time"], datetime)


def test_generic_adapter_best_effort_extraction():
    adapter = GenericJSONAdapter()
    raw = {"hostname": "mystery-host", "username": "unknown_user", "ip": "203.0.113.77", "severity": "low"}
    normalized = adapter.normalize(raw)
    assert normalized["source"] == "generic"
    assert normalized["entities"]["hosts"] == ["mystery-host"]
    assert normalized["entities"]["users"] == ["unknown_user"]
    assert normalized["entities"]["ips"] == ["203.0.113.77"]
    assert normalized["severity_raw"] == "low"


def test_generic_adapter_never_crashes_on_arbitrary_json():
    adapter = GenericJSONAdapter()
    weird_payloads = [
        {},
        {"a": {"b": {"c": [1, 2, 3]}}},
        {"ip": None, "host": None},
        {"ip": ["1.2.3.4", "5.6.7.8"]},
    ]
    for payload in weird_payloads:
        normalized = adapter.normalize(payload)
        assert "entities" in normalized
        assert isinstance(normalized["event_time"], datetime)


def test_get_adapter_falls_back_to_generic_for_unknown_format():
    adapter = get_adapter("some_totally_unknown_siem_format")
    assert adapter.format_name == "generic"


def test_get_adapter_returns_correct_known_adapters():
    assert get_adapter("elastic_ecs").format_name == "elastic_ecs"
    assert get_adapter("splunk_cim").format_name == "splunk_cim"
