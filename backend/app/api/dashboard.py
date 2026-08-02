"""Dashboard stats API (§9: "alert volume over time, severity
distribution, mean time-to-triage, false-positive rate, top attacked
assets"). Read-only aggregation over existing tables — no new models.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db import get_session
from app.models.agent_run import AgentRun
from app.models.alert import Alert

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


class VolumePoint(BaseModel):
    date: str
    count: int


class DashboardStats(BaseModel):
    total_alerts: int
    alert_volume_by_day: list[VolumePoint]
    severity_distribution: dict[str, int]
    false_positive_rate: float | None
    mean_time_to_triage_seconds: float | None
    top_attacked_assets: list[dict]


@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(days: int = 14, session: AsyncSession = Depends(get_session)):
    since = datetime.now(timezone.utc) - timedelta(days=days)

    alerts_result = await session.execute(select(Alert))
    alerts = alerts_result.scalars().all()

    # Alert volume by day (bucketed by event_time's UTC date)
    volume_counter: Counter[str] = Counter()
    for alert in alerts:
        event_time = alert.event_time
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        if event_time >= since:
            volume_counter[event_time.date().isoformat()] += 1
    alert_volume_by_day = [
        VolumePoint(date=day, count=count) for day, count in sorted(volume_counter.items())
    ]

    # Severity distribution + FP rate + MTTT — sourced from the Triage
    # Agent's own recorded output (AgentRun.output), not the raw source
    # severity_raw, since that's the analyst-facing judgment we care about.
    triage_runs_result = await session.execute(
        select(AgentRun).where(AgentRun.agent_name == "triage")
    )
    triage_runs = triage_runs_result.scalars().all()

    severity_counter: Counter[str] = Counter()
    fp_count = 0
    ttt_seconds: list[float] = []
    alerts_by_id = {a.id: a for a in alerts}

    for run in triage_runs:
        output = run.output or {}
        severity = output.get("severity")
        if severity:
            severity_counter[severity] += 1
        if output.get("is_likely_false_positive"):
            fp_count += 1

        alert_id = (run.input_snapshot or {}).get("alert_id")
        alert = alerts_by_id.get(alert_id)
        if alert is not None and run.ended_at is not None:
            alert_created = alert.created_at
            run_ended = run.ended_at
            if alert_created.tzinfo is None:
                alert_created = alert_created.replace(tzinfo=timezone.utc)
            if run_ended.tzinfo is None:
                run_ended = run_ended.replace(tzinfo=timezone.utc)
            ttt_seconds.append((run_ended - alert_created).total_seconds())

    false_positive_rate = fp_count / len(triage_runs) if triage_runs else None
    mean_time_to_triage = sum(ttt_seconds) / len(ttt_seconds) if ttt_seconds else None

    # Top attacked assets — most frequently appearing hosts/IPs across
    # all alerts' normalized entities.
    asset_counter: Counter[str] = Counter()
    for alert in alerts:
        entities = alert.entities or {}
        for host in entities.get("hosts", []):
            asset_counter[f"host:{host}"] += 1
        for ip in entities.get("ips", []):
            asset_counter[f"ip:{ip}"] += 1
    top_attacked_assets = [
        {"asset": asset, "count": count} for asset, count in asset_counter.most_common(10)
    ]

    return DashboardStats(
        total_alerts=len(alerts),
        alert_volume_by_day=alert_volume_by_day,
        severity_distribution=dict(severity_counter),
        false_positive_rate=false_positive_rate,
        mean_time_to_triage_seconds=mean_time_to_triage,
        top_attacked_assets=top_attacked_assets,
    )
