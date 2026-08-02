"""One-time (re-runnable) fetch + curation script for the MITRE ATT&CK dataset.

Sourced from the OFFICIAL public STIX bundle MITRE itself publishes at
https://github.com/mitre-attack/attack-stix-data (enterprise-attack.json,
~53MB, ~700 techniques). We do not ingest the full bundle into the repo or
into Chroma — instead this script downloads it to a temp location, extracts
`attack-pattern` objects, and filters down to a curated subset:

  1. Every technique ID our synthetic alert generator / ingestion adapters
     already reference (app/ingestion/adapters.py CATEGORY_TECHNIQUE_MAP),
     plus their parent technique if they are sub-techniques.
  2. A hand-picked list of other common enterprise techniques spanning the
     major tactics, so the RAG layer has reasonable breadth for
     "similar past incidents" / technique-lookup demos beyond exact matches.

The output (`data/mitre_attack_subset.json`) IS committed to the repo — it's
~40 techniques, well under 100KB, small enough to version like any other
fixture. This is real, official MITRE data, just scoped down for a demo
project rather than the full ~700-technique enterprise matrix.

Usage:
    python scripts/fetch_mitre_attack.py

Re-run any time to refresh from the latest official dataset.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)

OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_subset.json"

# Techniques our synthetic generator / ingestion adapters already reference
# (see app/ingestion/adapters.py CATEGORY_TECHNIQUE_MAP), plus their parents.
REFERENCED_TECHNIQUE_IDS = {
    "T1110",  # brute_force
    "T1071",  # suspicious_outbound (C2)
    "T1059.001", "T1059",  # malware_edr (PowerShell + parent)
    "T1218",  # malware_edr (signed binary proxy execution)
    "T1041",  # data_exfiltration
    "T1078.003", "T1078",  # privilege_escalation (valid accounts + parent)
    "T1566",  # phishing_reported
}

# Additional common enterprise techniques for RAG breadth, spanning major
# tactics beyond what our synthetic generator currently produces. Curated by
# hand for demo relevance, not exhaustive.
ADDITIONAL_CURATED_IDS = {
    "T1190",  # Exploit Public-Facing Application (initial access)
    "T1133",  # External Remote Services (initial access)
    "T1204",  # User Execution (execution)
    "T1053",  # Scheduled Task/Job (execution/persistence)
    "T1547",  # Boot or Logon Autostart Execution (persistence)
    "T1136",  # Create Account (persistence)
    "T1055",  # Process Injection (defense evasion/priv-esc)
    "T1070",  # Indicator Removal (defense evasion)
    "T1027",  # Obfuscated Files or Information (defense evasion)
    "T1548",  # Abuse Elevation Control Mechanism (priv-esc/defense evasion)
    "T1003",  # OS Credential Dumping (credential access)
    "T1110.001",  # Password Guessing (sub-technique of brute force)
    "T1087",  # Account Discovery (discovery)
    "T1082",  # System Information Discovery (discovery)
    "T1046",  # Network Service Discovery (discovery)
    "T1021",  # Remote Services (lateral movement)
    "T1021.001",  # Remote Desktop Protocol (lateral movement)
    "T1560",  # Archive Collected Data (collection)
    "T1005",  # Data from Local System (collection)
    "T1105",  # Ingress Tool Transfer (C2)
    "T1572",  # Protocol Tunneling (C2)
    "T1090",  # Proxy (C2)
    "T1567",  # Exfiltration Over Web Service (exfiltration)
    "T1486",  # Data Encrypted for Impact / ransomware (impact)
    "T1489",  # Service Stop (impact)
    "T1531",  # Account Access Removal (impact)
    "T1598",  # Phishing for Information (reconnaissance)
    "T1589",  # Gather Victim Identity Information (reconnaissance)
    "T1078.001",  # Default Accounts (sub-technique of valid accounts)
    "T1098",  # Account Manipulation (persistence/priv-esc)
}

CURATED_IDS = REFERENCED_TECHNIQUE_IDS | ADDITIONAL_CURATED_IDS

TACTIC_SHORTNAME_TO_LABEL = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def fetch_bundle(url: str) -> dict:
    print(f"Fetching {url} ...", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.loads(resp.read())


def extract_technique_id(stix_obj: dict) -> str | None:
    for ref in stix_obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def extract_url(stix_obj: dict) -> str | None:
    for ref in stix_obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url")
    return None


def curate(bundle: dict) -> list[dict]:
    curated = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        technique_id = extract_technique_id(obj)
        if technique_id not in CURATED_IDS:
            continue
        tactics = [
            TACTIC_SHORTNAME_TO_LABEL.get(kcp["phase_name"], kcp["phase_name"])
            for kcp in obj.get("kill_chain_phases", [])
            if kcp.get("kill_chain_name") == "mitre-attack"
        ]
        curated.append(
            {
                "technique_id": technique_id,
                "name": obj.get("name"),
                "description": (obj.get("description") or "").split("\n")[0],
                "tactics": tactics,
                "platforms": obj.get("x_mitre_platforms", []),
                "url": extract_url(obj),
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            }
        )
    curated.sort(key=lambda t: t["technique_id"])
    return curated


def main() -> None:
    bundle = fetch_bundle(ATTACK_STIX_URL)
    curated = curate(bundle)
    found_ids = {t["technique_id"] for t in curated}
    missing = CURATED_IDS - found_ids
    if missing:
        print(f"WARNING: {len(missing)} curated IDs not found in bundle: {sorted(missing)}", file=sys.stderr)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(
            {
                "source": "https://github.com/mitre-attack/attack-stix-data (official MITRE ATT&CK Enterprise STIX bundle)",
                "note": (
                    "Curated subset for demo/portfolio scope, not the full "
                    "~700-technique enterprise matrix. Re-run "
                    "scripts/fetch_mitre_attack.py to refresh from the "
                    "latest official dataset or edit CURATED_IDS to expand."
                ),
                "technique_count": len(curated),
                "techniques": curated,
            },
            f,
            indent=2,
        )
    print(f"Wrote {len(curated)} techniques to {OUTPUT_PATH}", file=sys.stderr)


if __name__ == "__main__":
    main()
