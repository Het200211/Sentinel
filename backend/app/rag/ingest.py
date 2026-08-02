"""Ingestion of the MITRE ATT&CK curated subset and runbook markdown docs
into the Chroma vector store (§5).

Run via:
    python -m app.rag.ingest

Idempotent — uses `upsert` so re-running after edits to the runbooks or a
refresh of the MITRE dataset simply updates existing entries rather than
duplicating them.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.rag.vector_store import (
    MITRE_COLLECTION_NAME,
    RUNBOOK_COLLECTION_NAME,
    get_vector_store,
)

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
RUNBOOKS_DIR = Path(__file__).resolve().parent.parent.parent / "docs" / "runbooks"
MITRE_SUBSET_PATH = DATA_DIR / "mitre_attack_subset.json"


def ingest_mitre_attack(store=None) -> int:
    """Ingest data/mitre_attack_subset.json into the MITRE collection.

    Each technique becomes one document: "{id} {name}: {description}" so a
    similarity search against natural-language alert descriptions can
    surface the right technique even without an exact ID match.
    """
    store = store or get_vector_store()
    if not MITRE_SUBSET_PATH.exists():
        raise FileNotFoundError(
            f"{MITRE_SUBSET_PATH} not found — run "
            "scripts/fetch_mitre_attack.py first."
        )
    with open(MITRE_SUBSET_PATH) as f:
        data = json.load(f)

    techniques = data["techniques"]
    ids, documents, metadatas = [], [], []
    for t in techniques:
        doc_text = f"{t['technique_id']} {t['name']}: {t['description']}"
        ids.append(t["technique_id"])
        documents.append(doc_text)
        metadatas.append(
            {
                "technique_id": t["technique_id"],
                "name": t["name"],
                "tactics": ", ".join(t["tactics"]),
                "url": t.get("url") or "",
                "is_subtechnique": t.get("is_subtechnique", False),
            }
        )
    store.upsert(MITRE_COLLECTION_NAME, ids, documents, metadatas)
    return len(ids)


def ingest_runbooks(store=None) -> int:
    """Ingest docs/runbooks/*.md (excluding the provenance note) into the
    runbooks collection, one document per file.
    """
    store = store or get_vector_store()
    ids, documents, metadatas = [], [], []
    for path in sorted(RUNBOOKS_DIR.glob("*.md")):
        if path.name.startswith("_"):
            continue
        text = path.read_text()
        category = path.stem
        ids.append(f"runbook-{category}")
        documents.append(text)
        metadatas.append({"category": category, "source_file": path.name})
    if ids:
        store.upsert(RUNBOOK_COLLECTION_NAME, ids, documents, metadatas)
    return len(ids)


def main() -> None:
    store = get_vector_store()
    mitre_count = ingest_mitre_attack(store)
    runbook_count = ingest_runbooks(store)
    print(f"Ingested {mitre_count} MITRE ATT&CK techniques.", file=sys.stderr)
    print(f"Ingested {runbook_count} runbooks.", file=sys.stderr)


if __name__ == "__main__":
    main()
