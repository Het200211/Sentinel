"""Library of realistic mock enrichment responses (§12). Used whenever an
integration's API key is missing or still a REPLACE_ME placeholder, so the
pipeline stays fully demoable/testable with zero real keys. Shapes loosely
mirror the real APIs' actual JSON response structure.
"""

MOCK_VIRUSTOTAL_IP_RESPONSE = {
    "mock": True,
    "data": {
        "type": "ip_address",
        "attributes": {
            "last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 71, "undetected": 8},
            "reputation": -12,
            "country": "US",
            "as_owner": "EXAMPLE-DOC-NET",
        },
    },
}

MOCK_VIRUSTOTAL_HASH_RESPONSE = {
    "mock": True,
    "data": {
        "type": "file",
        "attributes": {
            "last_analysis_stats": {"malicious": 52, "suspicious": 2, "harmless": 0, "undetected": 20},
            "popular_threat_classification": {"suggested_threat_label": "trojan.generic/agent"},
            "type_description": "Win32 EXE",
        },
    },
}

MOCK_ABUSEIPDB_RESPONSE = {
    "mock": True,
    "data": {
        "ipAddress": "203.0.113.0",
        "abuseConfidenceScore": 87,
        "countryCode": "US",
        "isp": "Example Documentation Hosting",
        "totalReports": 23,
        "lastReportedAt": "2026-07-01T12:00:00+00:00",
    },
}

MOCK_OTX_RESPONSE = {
    "mock": True,
    "pulse_info": {
        "count": 6,
        "pulses": [
            {"name": "Synthetic Test Threat Cluster #14", "tags": ["trojan", "c2"], "malware_families": ["Generic.Agent"]}
        ],
    },
    "reputation": 0,
}

MOCK_GEOIP_RESPONSE = {
    "mock": True,
    "country": "United States",
    "country_code": "US",
    "city": "Ashburn",
    "latitude": 39.0438,
    "longitude": -77.4874,
    "asn": "AS00000 Example Documentation Networks",
}
