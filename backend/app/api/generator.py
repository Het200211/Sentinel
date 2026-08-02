"""Dev/demo convenience API for the synthetic alert generator (§5, §10.3).
Separate from the ingestion webhook (app/api/ingestion.py) — this endpoint
exists so the pipeline can be demoed/tested with zero external data
sources, by generating synthetic alerts and running them straight through
the same ElasticECSAdapter normalization path real ingested data would use.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.ws import manager as ws_manager
from app.core.db import get_session
from app.generator.synthetic import AlertCategory, generate_batch
from app.ingestion.adapters import ADAPTERS
from app.models.alert import Alert
from app.schemas.alert import AlertRead

router = APIRouter(prefix="/api/v1/generator", tags=["generator"])


@router.post("/run", response_model=list[AlertRead], status_code=201)
async def run_generator(
    count: int = 10,
    category: str | None = None,
    session: AsyncSession = Depends(get_session),
):
    if count < 1 or count > 500:
        raise HTTPException(status_code=400, detail="count must be between 1 and 500")

    if category is not None:
        try:
            AlertCategory(category)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown category '{category}'. Valid categories: {[c.value for c in AlertCategory]}",
            )

    raw_alerts = generate_batch(count, category)
    adapter = ADAPTERS["elastic_ecs"]  # synthetic generator emits ECS-shaped payloads

    created = []
    for raw in raw_alerts:
        normalized = adapter.normalize(raw)
        alert = Alert(
            source="synthetic_generator",
            raw_payload=normalized["raw_payload"],
            event_time=normalized["event_time"],
            severity_raw=normalized["severity_raw"],
            entities=normalized["entities"],
            mitre_technique_guess=normalized["mitre_technique_guess"],
        )
        session.add(alert)
        created.append(alert)

    await session.commit()
    for alert in created:
        await session.refresh(alert)
    for alert in created:
        await ws_manager.broadcast({
            "type": "alert.created",
            "alert": AlertRead.model_validate(alert).model_dump(mode="json"),
        })
    return created


@router.get("/categories")
async def list_categories():
    return {"categories": [c.value for c in AlertCategory]}
