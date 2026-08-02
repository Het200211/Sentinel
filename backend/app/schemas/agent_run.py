"""Pydantic v2 read schema for AgentRun (§9 — the "glass box" agent trace
viewer needs to show exactly what each agent-graph node saw and produced).
"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AgentRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str | None
    agent_name: str
    input_snapshot: dict
    output: dict
    tokens_used: int
    latency_ms: int
    model_version: str
    started_at: datetime
    ended_at: datetime | None
