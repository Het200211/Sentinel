"""SourceAdapter interface + implementations (§5, §10.3).

Each adapter maps a raw alert payload (in whatever shape its source system
produces) into the canonical Alert fields our API/DB expect. Adapters never
raise on missing/malformed fields — they degrade gracefully (empty
entities, `severity_raw=None`, etc.) so a weird upstream payload never
crashes ingestion; instead, all raw data is preserved verbatim in
`raw_payload` for the record.

Add a new source format by subclassing SourceAdapter and registering it in
ADAPTERS at the bottom of this module.
"""
from abc import ABC, abstractmethod
from datetime import datetime, timezone


def _safe_get(d: dict, *path, default=None):
    """Nested dict.get() that never raises, even if an intermediate value
    isn't a dict (some real-world payloads have inconsistent shapes)."""
    cur = d
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
        if cur is None:
            return default
    return cur


def _dedupe(items: list[str]) -> list[str]:
    seen = []
    for i in items:
        if i and i not in seen:
            seen.append(i)
    return seen


class SourceAdapter(ABC):
    """Interface every source-format adapter implements. `format_name` is
    the key clients pass in the ingestion webhook to select this adapter.
    """

    format_name: str

    @abstractmethod
    def normalize(self, raw_payload: dict) -> dict:
        """Returns a dict with keys matching AlertCreate: source,
        raw_payload, event_time, severity_raw, entities, mitre_technique_guess.
        `raw_payload` in the return value should be the original input,
        preserved verbatim for audit/hallucination-check purposes (§8).
        """
        raise NotImplementedError


# Very small, local heuristic map from ECS/CIM event category+action to a
# rough MITRE technique guess. This is intentionally minimal — a real
# semantic mapping is the Triage Agent's job in Phase 6, informed by the
# RAG-indexed MITRE ATT&CK dataset in Phase 5. This is just a placeholder
# so `mitre_technique_guess` isn't always empty for obviously-mappable
# synthetic categories.
_HEURISTIC_MITRE_MAP = {
    "brute_force": ["T1110"],
    "suspicious_outbound": ["T1071"],
    "malware_edr": ["T1059.001", "T1218"],
    "data_exfiltration": ["T1041"],
    "privilege_escalation": ["T1078.003"],
    "phishing_reported": ["T1566"],
}


class ElasticECSAdapter(SourceAdapter):
    """Adapter for Elastic Common Schema (ECS)-style JSON — the shape our
    own synthetic generator produces (`@timestamp`, `event.*`, `source.ip`,
    `destination.ip`, `host.name`, `user.name`, `process.command_line`,
    `file.hash.sha256`, `email.*`)."""

    format_name = "elastic_ecs"

    def normalize(self, raw_payload: dict) -> dict:
        event_time_raw = raw_payload.get("@timestamp")
        try:
            event_time = datetime.fromisoformat(event_time_raw) if event_time_raw else datetime.now(timezone.utc)
        except ValueError:
            event_time = datetime.now(timezone.utc)

        ips = _dedupe([
            _safe_get(raw_payload, "source", "ip"),
            _safe_get(raw_payload, "destination", "ip"),
            _safe_get(raw_payload, "threat", "indicator", "ip"),
        ])
        hosts = _dedupe([_safe_get(raw_payload, "host", "name")])
        users = _dedupe([
            _safe_get(raw_payload, "user", "name"),
            _safe_get(raw_payload, "actor", "name"),
        ])
        hashes = _dedupe([_safe_get(raw_payload, "file", "hash", "sha256")])

        category = _safe_get(raw_payload, "sentinel", "category")
        severity_raw = _safe_get(raw_payload, "event", "severity") or category

        return {
            "source": "elastic_ecs",
            "raw_payload": raw_payload,
            "event_time": event_time,
            "severity_raw": str(severity_raw) if severity_raw else None,
            "entities": {"ips": ips, "hosts": hosts, "users": users, "hashes": hashes},
            "mitre_technique_guess": _HEURISTIC_MITRE_MAP.get(category, []),
        }


class SplunkCIMAdapter(SourceAdapter):
    """Adapter for Splunk Common Information Model (CIM)-style JSON —
    typically flatter field names (`src_ip`, `dest_ip`, `user`,
    `dest_host`, `process`, `file_hash`, `_time`)."""

    format_name = "splunk_cim"

    def normalize(self, raw_payload: dict) -> dict:
        event_time_raw = raw_payload.get("_time")
        try:
            if isinstance(event_time_raw, (int, float)):
                event_time = datetime.fromtimestamp(event_time_raw, tz=timezone.utc)
            elif event_time_raw:
                event_time = datetime.fromisoformat(event_time_raw)
            else:
                event_time = datetime.now(timezone.utc)
        except (ValueError, OSError):
            event_time = datetime.now(timezone.utc)

        ips = _dedupe([raw_payload.get("src_ip"), raw_payload.get("dest_ip")])
        hosts = _dedupe([raw_payload.get("dest_host") or raw_payload.get("host")])
        users = _dedupe([raw_payload.get("user")])
        hashes = _dedupe([raw_payload.get("file_hash")])

        category = raw_payload.get("sentinel_category")
        severity_raw = raw_payload.get("severity") or category

        return {
            "source": "splunk_cim",
            "raw_payload": raw_payload,
            "event_time": event_time,
            "severity_raw": str(severity_raw) if severity_raw else None,
            "entities": {"ips": ips, "hosts": hosts, "users": users, "hashes": hashes},
            "mitre_technique_guess": _HEURISTIC_MITRE_MAP.get(category, []),
        }


class GenericJSONAdapter(SourceAdapter):
    """Best-effort fallback for arbitrary/unknown JSON shapes (used by the
    webhook endpoint when the caller doesn't specify — or we don't
    recognize — a known source format). Scans common key names at the top
    level and one level of nesting; never raises on unexpected shapes."""

    format_name = "generic"

    _IP_KEYS = ["ip", "ips", "src_ip", "source_ip", "dest_ip", "destination_ip"]
    _HOST_KEYS = ["host", "hostname", "host_name", "device_name"]
    _USER_KEYS = ["user", "username", "user_name", "account"]
    _HASH_KEYS = ["hash", "sha256", "file_hash", "md5"]
    _TIME_KEYS = ["@timestamp", "timestamp", "time", "_time", "event_time"]

    def _collect(self, raw_payload: dict, keys: list[str]) -> list[str]:
        found = []
        for key in keys:
            value = raw_payload.get(key)
            if isinstance(value, list):
                found.extend(str(v) for v in value)
            elif value is not None:
                found.append(str(value))
        return _dedupe(found)

    def normalize(self, raw_payload: dict) -> dict:
        event_time = datetime.now(timezone.utc)
        for key in self._TIME_KEYS:
            raw_val = raw_payload.get(key)
            if raw_val is None:
                continue
            try:
                if isinstance(raw_val, (int, float)):
                    event_time = datetime.fromtimestamp(raw_val, tz=timezone.utc)
                else:
                    event_time = datetime.fromisoformat(str(raw_val))
                break
            except (ValueError, OSError):
                continue

        return {
            "source": "generic",
            "raw_payload": raw_payload,
            "event_time": event_time,
            "severity_raw": str(raw_payload.get("severity")) if raw_payload.get("severity") else None,
            "entities": {
                "ips": self._collect(raw_payload, self._IP_KEYS),
                "hosts": self._collect(raw_payload, self._HOST_KEYS),
                "users": self._collect(raw_payload, self._USER_KEYS),
                "hashes": self._collect(raw_payload, self._HASH_KEYS),
            },
            "mitre_technique_guess": [],
        }


ADAPTERS: dict[str, SourceAdapter] = {
    ElasticECSAdapter.format_name: ElasticECSAdapter(),
    SplunkCIMAdapter.format_name: SplunkCIMAdapter(),
    GenericJSONAdapter.format_name: GenericJSONAdapter(),
}


def get_adapter(format_name: str) -> SourceAdapter:
    """Returns the adapter for a given format name, falling back to the
    generic best-effort adapter for unrecognized formats rather than
    raising — ingestion should never hard-fail just because we don't have
    a specific adapter for a source yet."""
    return ADAPTERS.get(format_name, ADAPTERS["generic"])
