"""Sentinel FastAPI application entrypoint."""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.logging import configure_logging
from app.core.middleware import RequestLoggingMiddleware
from app.core.tracing import configure_tracing, instrument_app

# Logging/tracing are configured at import time, before any router module
# (which may log during import, e.g. enrichment clients) is imported, so
# no log line is ever emitted through an unconfigured structlog/otel setup.
configure_logging()
configure_tracing()

from app.api import (
    alerts,
    approvals,
    correlation_agent,
    dashboard,
    enrichment,
    enrichment_agent,
    evals,
    generator,
    incident_extras,
    incidents,
    ingestion,
    pipeline,
    rag,
    recommendation_agent,
    report_writer,
    triage,
    ws,
)

app = FastAPI(
    title="Sentinel",
    description="Agentic SOC Automation Platform",
    version="0.1.0",
)

instrument_app(app)

# Dev/demo CORS: the Next.js frontend (§9) runs on a different origin
# (localhost:3000) than the backend (localhost:8000). Wide open for a
# portfolio demo running only on localhost — would be locked down to a
# specific origin allowlist for any real deployment.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RequestLoggingMiddleware)

app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(incident_extras.router)
app.include_router(ingestion.router)
app.include_router(generator.router)
app.include_router(enrichment.router)
app.include_router(rag.router)
app.include_router(triage.router)
app.include_router(enrichment_agent.router)
app.include_router(correlation_agent.router)
app.include_router(report_writer.router)
app.include_router(recommendation_agent.router)
app.include_router(pipeline.router)
app.include_router(approvals.router)
app.include_router(dashboard.router)
app.include_router(evals.router)
app.include_router(ws.router)


@app.get("/api/v1/health")
async def health():
    return {"status": "ok"}
