"""Application settings loaded from environment variables (.env), with
sane local-dev defaults. See .env.example for the full list of variables
and §12 of the build spec for the mock/degraded-mode API key policy.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- LLM ---
    anthropic_api_key: str = "sk-ant-REPLACE_ME"
    anthropic_model: str = "claude-sonnet-4-6"
    # Optional: set this to route the Anthropic client through a Microsoft
    # Foundry (Azure AI Foundry) Claude deployment instead of api.anthropic.com
    # directly. This is just the bare Foundry *resource* name (the subdomain
    # segment in `https://<resource>.services.ai.azure.com/...`), NOT a full
    # project/endpoint URL — `anthropic.AsyncAnthropicFoundry` builds the
    # correct `/anthropic/` base URL and auth headers from this name itself.
    # Leave empty/unset to use the direct Anthropic API (default).
    anthropic_foundry_resource: str = ""

    # --- Enrichment ---
    virustotal_api_key: str = "REPLACE_ME"
    abuseipdb_api_key: str = "REPLACE_ME"
    otx_api_key: str = "REPLACE_ME"
    maxmind_geolite_license_key: str = "REPLACE_ME"

    # --- Database ---
    # Defaults to SQLite since this dev sandbox has no Docker Hub/conda
    # access to run real Postgres (see PROGRESS.md). Set to a
    # postgresql+asyncpg:// URL in a networked environment to use real PG.
    database_url: str = "sqlite+aiosqlite:///./sentinel_dev.db"

    # --- Redis ---
    # "fakeredis://" triggers the in-process fakeredis substitute; any other
    # value is treated as a real redis:// URL.
    redis_url: str = "fakeredis://"

    # --- Vector store ---
    chroma_persist_dir: str = "./chroma_data"

    # --- Auth ---
    jwt_secret_key: str = "REPLACE_ME_with_a_long_random_string"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    # --- App ---
    app_env: str = "development"
    log_level: str = "INFO"
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # --- Guardrails ---
    max_tokens_per_agent_run: int = 4096
    max_tool_calls_per_incident: int = 20

    # --- Concurrency (Phase 12 burst-test mitigation; see PROGRESS.md and
    # README.md's `worker/` limitation entry for the full story) ---
    # Caps how many /run-pipeline requests may be actively executing the
    # agent graph at once; requests beyond this queue on an in-process
    # asyncio.Semaphore rather than all hitting the DB simultaneously. This
    # is a lightweight stand-in for a real task queue, not a replacement
    # for one — it only helps within a single process.
    max_concurrent_pipeline_runs: int = 4

    # --- Enrichment caching (§6) ---
    enrichment_cache_ttl_seconds: int = 3600

    # --- Agent graph cost-control (§7) ---
    # If the Triage Agent flags an alert as a likely false positive with at
    # least this confidence, the Enrichment/Threat-Intel node is skipped
    # entirely to save API calls/tokens on alerts unlikely to be real.
    fp_skip_enrichment_confidence_threshold: float = 0.75

    # --- Correlation Agent (§7.3) ---
    # Baseline time window for `query_related_alerts(entity, time_window)`:
    # alerts sharing an entity (IP/host/user) whose event_time falls within
    # +/- this many minutes of the alert being correlated are considered
    # candidates for the same incident. The Correlation Agent may request a
    # narrower/wider window per-call, but it is always clamped to
    # [correlation_min_time_window_minutes, correlation_max_time_window_minutes]
    # so it can never accidentally (or be prompted to) correlate against the
    # entire alert history in one call.
    correlation_default_time_window_minutes: int = 60
    correlation_min_time_window_minutes: int = 5
    correlation_max_time_window_minutes: int = 240

    # --- Demo mode ---
    simulate_execution: bool = False

    # --- Observability (§10.10) ---
    # Service name attached to every structured log line and trace span,
    # so logs/traces from this backend are identifiable if aggregated
    # alongside other services later.
    otel_service_name: str = "sentinel-backend"
    # If set, traces are exported via OTLP/gRPC to this collector endpoint
    # (e.g. "http://localhost:4317" for a local Jaeger/Tempo/OTel-Collector
    # instance). Left empty by default: traces are printed to stdout as
    # structured JSON instead (via a console exporter), so observability is
    # visible with zero extra infrastructure for the demo, per §12's
    # "everything runnable without extra setup" spirit. Set this env var to
    # point at a real collector without any code changes.
    otel_exporter_otlp_endpoint: str = ""


def is_placeholder(value: str) -> bool:
    """True if a config value is still an unfilled placeholder (§12)."""
    return not value or "REPLACE_ME" in value


settings = Settings()
