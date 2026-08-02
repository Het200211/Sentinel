"""Tool implementation for the Correlation Agent (§7.3):
`query_related_alerts(entity, time_window)`.

Scope: alerts sharing the given entity value (an IP, hostname, or
username — checked across all three of `Alert.entities["ips"/"hosts"/
"users"]`, not just one) whose `event_time` falls within a **symmetric**
window (+/- `time_window_minutes`) of the anchor alert's `event_time`.
Symmetric, not one-directional, because ingestion order isn't guaranteed
— a step earlier in a kill chain could be ingested slightly after a later
one.

The window is configurable per §7.3's `time_window` parameter, but always
clamped to [`correlation_min_time_window_minutes`,
`correlation_max_time_window_minutes`] (§7 cost control) so neither the
model nor a caller can request "correlate against the entire alert
history" in one call.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.alert import Alert

CORRELATION_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "query_related_alerts",
        "description": (
            "Find other alerts sharing an entity (IP, hostname, or username) "
            "with the anchor alert, within a time window around it. Use this "
            "to look for kill-chain stitching across alerts."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string", "description": "The IP/hostname/username to search for."},
                "time_window_minutes": {
                    "type": "integer",
                    "description": (
                        "Minutes before/after the anchor alert's event_time to "
                        "search within. Optional — a sensible default is used "
                        "if omitted, and any value is clamped to a safe range."
                    ),
                },
            },
            "required": ["entity"],
        },
    },
]


def _clamp_window(time_window_minutes: int | None) -> int:
    if time_window_minutes is None:
        return settings.correlation_default_time_window_minutes
    return max(
        settings.correlation_min_time_window_minutes,
        min(time_window_minutes, settings.correlation_max_time_window_minutes),
    )


async def query_related_alerts(
    anchor_alert: Alert, entity: str, session: AsyncSession, time_window_minutes: int | None = None
) -> dict[str, Any]:
    window_minutes = _clamp_window(time_window_minutes)
    window = timedelta(minutes=window_minutes)
    lower = anchor_alert.event_time - window
    upper = anchor_alert.event_time + window

    result = await session.execute(select(Alert).where(Alert.id != anchor_alert.id))
    candidates = result.scalars().all()

    matches = []
    for alert in candidates:
        if not (lower <= alert.event_time <= upper):
            continue
        entities = alert.entities or {}
        if entity in (entities.get("ips") or []) or entity in (entities.get("hosts") or []) or entity in (
            entities.get("users") or []
        ):
            matches.append(
                {
                    "alert_id": alert.id,
                    "category": alert.severity_raw,
                    "event_time": alert.event_time.isoformat(),
                    "entities": alert.entities,
                }
            )

    return {
        "entity": entity,
        "time_window_minutes": window_minutes,
        "matches": matches,
    }


def make_execute_tool(anchor_alert: Alert):
    """Binds the anchor alert (needed to compute the time window and to
    exclude itself from results) into a dispatcher matching the
    `ToolExecutor` signature expected by `AgentLLMClient.run_tool_loop`.
    """

    async def execute_tool(tool_name: str, tool_input: dict[str, Any], session: AsyncSession) -> dict[str, Any]:
        if tool_name == "query_related_alerts":
            return await query_related_alerts(
                anchor_alert,
                tool_input["entity"],
                session,
                tool_input.get("time_window_minutes"),
            )
        raise ValueError(f"Unknown tool: {tool_name}")

    return execute_tool
