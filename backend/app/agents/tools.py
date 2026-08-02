"""Tool implementations available to agents (§7).

`get_asset_context` / `get_user_context` are honestly-scoped: this project
has no real CMDB or user-directory integration, so "context" is derived
from this system's own alert history (has this host/user appeared in
prior alerts? how many, what severities?) rather than fabricated asset
inventory data. This is documented here and is not a stand-in for a real
EDR/IAM lookup.

`lookup_similar_past_incidents` is a thin wrapper over the RAG retrieval
layer built in Phase 5 (`app/rag/retrieval.py`).
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.rag.retrieval import query_similar_incidents

# Anthropic tool-use JSON schema definitions for the Triage Agent's
# information-gathering tools (§7.1). The final structured-output
# submission is a separate "tool" appended by the LLM client, not listed
# here, so this list can be shared across agents that use these tools.
TRIAGE_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_asset_context",
        "description": (
            "Get historical alert context for a hostname — how many prior "
            "alerts involved this host and at what severities/categories. "
            "Derived from this system's own alert history, not a real "
            "CMDB/asset inventory."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"hostname": {"type": "string"}},
            "required": ["hostname"],
        },
    },
    {
        "name": "get_user_context",
        "description": (
            "Get historical alert context for a username — how many prior "
            "alerts involved this user and at what severities/categories. "
            "Derived from this system's own alert history, not a real "
            "user directory/IAM lookup."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"username": {"type": "string"}},
            "required": ["username"],
        },
    },
    {
        "name": "lookup_similar_past_incidents",
        "description": (
            "Semantic search over previously closed incidents to find "
            "similar past cases, via the RAG vector store."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
]


async def get_asset_context(hostname: str, session: AsyncSession) -> dict[str, Any]:
    result = await session.execute(select(Alert))
    all_alerts = result.scalars().all()
    matching = [a for a in all_alerts if hostname in (a.entities or {}).get("hosts", [])]
    return {
        "hostname": hostname,
        "prior_alert_count": len(matching),
        "prior_categories": sorted({a.severity_raw for a in matching if a.severity_raw}),
        "source": "internal_alert_history",
        "note": "Derived from this system's alert history, not a real CMDB.",
    }


async def get_user_context(username: str, session: AsyncSession) -> dict[str, Any]:
    result = await session.execute(select(Alert))
    all_alerts = result.scalars().all()
    matching = [a for a in all_alerts if username in (a.entities or {}).get("users", [])]
    return {
        "username": username,
        "prior_alert_count": len(matching),
        "prior_categories": sorted({a.severity_raw for a in matching if a.severity_raw}),
        "source": "internal_alert_history",
        "note": "Derived from this system's alert history, not a real user directory.",
    }


async def lookup_similar_past_incidents(query: str, session: AsyncSession | None = None) -> dict[str, Any]:
    hits = query_similar_incidents(query, n_results=3)
    return {
        "query": query,
        "matches": [
            {"incident_id": h["id"], "summary": h["document"], "metadata": h["metadata"]}
            for h in hits
        ],
    }


TOOL_DISPATCH = {
    "get_asset_context": lambda args, session: get_asset_context(args["hostname"], session),
    "get_user_context": lambda args, session: get_user_context(args["username"], session),
    "lookup_similar_past_incidents": lambda args, session: lookup_similar_past_incidents(args["query"], session),
}


async def execute_tool(tool_name: str, tool_input: dict[str, Any], session: AsyncSession) -> dict[str, Any]:
    if tool_name not in TOOL_DISPATCH:
        raise ValueError(f"Unknown tool: {tool_name}")
    return await TOOL_DISPATCH[tool_name](tool_input, session)
