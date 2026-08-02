# Sentinel backend — Phase 11 (§10.11) full-stack Docker image.
#
# NOTE: This dev sandbox has no Docker Hub / container-registry access (see
# PROGRESS.md Phase 1 deviation), so `docker build`/`docker compose up`
# using this file cannot be exercised here. It is written to be correct and
# ready to use in any environment that *can* pull base images — no code
# changes needed there. Local dev/testing in this sandbox instead runs the
# backend directly via `.venv` + uvicorn (see README "Running locally").
FROM python:3.11-slim

WORKDIR /app

# System deps needed by asyncpg / psycopg-style wheels and healthchecks.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --retries=10 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
