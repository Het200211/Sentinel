"""Ingestion API — accepts arbitrary external alert JSON via webhook,
normalizes it through the adapter pattern (§5), and stores it as a
canonical Alert. This is the "accepts arbitrary external JSON" half of
§10.3; the synthetic generator's own dev/demo convenience endpoint lives
in app/api/generator.py.
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.ws import manager as ws_manager
from app.core.db import get_session
from app.ingestion.adapters import ADAPTERS, get_adapter
from app.models.alert import Alert
from app.schemas.alert import AlertRead

router = APIRouter(prefix="/api/v1/alerts", tags=["ingestion"])


class IngestRequest(BaseModel):
    """`source_format` selects the normalization adapter (see
    app/ingestion/adapters.py::ADAPTERS for the registered set). Unknown
    values fall back to the generic best-effort adapter rather than
    rejecting the request — ingestion should be resilient to sources we
    don't have a dedicated adapter for yet."""
    source_format: str = "generic"
    payload: dict


@router.post("/ingest", response_model=AlertRead, status_code=201)
async def ingest_alert(body: IngestRequest, session: AsyncSession = Depends(get_session)):
    if not body.payload:
        raise HTTPException(status_code=400, detail="payload must be a non-empty JSON object")

    adapter = get_adapter(body.source_format)
    try:
        normalized = adapter.normalize(body.payload)
    except Exception as exc:  # noqa: BLE001 - adapters must never crash ingestion
        raise HTTPException(
            status_code=422,
            detail=f"Failed to normalize payload with adapter '{adapter.format_name}': {exc}",
        )

    alert = Alert(
        source=normalized["source"],
        raw_payload=normalized["raw_payload"],
        event_time=normalized["event_time"],
        severity_raw=normalized["severity_raw"],
        entities=normalized["entities"],
        mitre_technique_guess=normalized["mitre_technique_guess"],
    )
    session.add(alert)
    await session.commit()
    await session.refresh(alert)
    await ws_manager.broadcast({
        "type": "alert.created",
        "alert": AlertRead.model_validate(alert).model_dump(mode="json"),
    })
    return alert


@router.get("/ingest/formats")
async def list_supported_formats():
    """Lists registered source-format adapters, for API discoverability."""
    return {"formats": list(ADAPTERS.keys())}
