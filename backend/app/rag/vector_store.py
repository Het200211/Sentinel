"""Chroma vector store adapter (§3, §5).

Wraps Chroma behind a small interface so the vector store could be swapped
for Qdrant or another backend later without touching call sites. Uses
Chroma's local, persistent client (zero-infra, no server process) and its
default embedding function — a local ONNX MiniLM model (all-MiniLM-L6-v2,
384-dim) that runs on-device after a one-time download. This deliberately
avoids depending on an LLM API key for embeddings: RAG ingestion and
retrieval work fully offline even with placeholder Anthropic/OpenAI keys.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import chromadb
from chromadb.utils import embedding_functions

from app.core.config import Settings

MITRE_COLLECTION_NAME = "mitre_attack_techniques"
RUNBOOK_COLLECTION_NAME = "runbooks"
INCIDENT_COLLECTION_NAME = "past_incidents"


class VectorStore:
    """Thin adapter around a Chroma persistent client."""

    def __init__(self, persist_dir: str):
        self._client = chromadb.PersistentClient(path=persist_dir)
        self._embedding_fn = embedding_functions.DefaultEmbeddingFunction()

    def get_or_create_collection(self, name: str):
        return self._client.get_or_create_collection(
            name=name, embedding_function=self._embedding_fn
        )

    def upsert(
        self,
        collection_name: str,
        ids: list[str],
        documents: list[str],
        metadatas: list[dict[str, Any]],
    ) -> None:
        collection = self.get_or_create_collection(collection_name)
        collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

    def query(
        self,
        collection_name: str,
        query_text: str,
        n_results: int = 5,
        where: dict | None = None,
    ) -> list[dict[str, Any]]:
        collection = self.get_or_create_collection(collection_name)
        if collection.count() == 0:
            return []
        n_results = min(n_results, collection.count())
        result = collection.query(
            query_texts=[query_text], n_results=n_results, where=where
        )
        hits = []
        ids = result.get("ids", [[]])[0]
        docs = result.get("documents", [[]])[0]
        metas = result.get("metadatas", [[]])[0]
        dists = result.get("distances", [[]])[0]
        for i in range(len(ids)):
            hits.append(
                {
                    "id": ids[i],
                    "document": docs[i],
                    "metadata": metas[i],
                    "distance": dists[i],
                }
            )
        return hits

    def count(self, collection_name: str) -> int:
        return self.get_or_create_collection(collection_name).count()


@lru_cache
def get_vector_store(persist_dir: str | None = None) -> VectorStore:
    """Memoized VectorStore instance (one Chroma client per persist dir)."""
    if persist_dir is None:
        persist_dir = Settings().chroma_persist_dir
    return VectorStore(persist_dir)
