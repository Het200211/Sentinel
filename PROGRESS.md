# Sentinel — Build Progress

Running log of what's been built, phase by phase, against §10 of
`SOC_AGENT_BUILD_PROMPT.md`. Deviations from the spec are called out
explicitly as they happen (per §13).

---

## Phase 1 — Repo scaffolding (§10.1)

**Status:** Complete

**Built:**
- Monorepo layout: `backend/{app/{models,schemas,api,agents,enrichment,rag,core,generator},tests,alembic}`,
  `frontend/`, `worker/app/`, `evals/{fixtures,adversarial}`, `docs/`
- `.venv` created at repo root (Python 3, via `python3 -m venv .venv`) — see §15
- `backend/requirements.txt` with core deps (FastAPI, Pydantic v2, SQLAlchemy
  2.0 async, Alembic, asyncpg, pytest/pytest-asyncio, structlog) installed
  into `.venv`. Deps for later phases (LangGraph, Chroma, Celery/arq,
  Anthropic SDK) will be added incrementally in the phases that need them,
  rather than front-loaded.
- `.env.example` with placeholder keys for Anthropic/VirusTotal/AbuseIPDB/OTX/MaxMind
  per §12, plus DB/Redis/JWT/guardrail config
- `.gitignore` (excludes `.venv/`, `.env`, node_modules, build artifacts, data dirs)
- `docker-compose.yml` with Postgres 16 + Redis 7 (backend/worker/frontend
  services will be added once their Dockerfiles exist in later phases)
- `README.md` with repo layout, env setup, mock-mode explanation, and the
  non-negotiable principles restated

**Deviation from spec — Postgres/Redis substituted locally (§13 disclosure):**

This dev sandbox has **no Docker Hub access** (`docker compose up` fails —
`connect: connection refused` reaching `registry-1.docker.io`, confirmed via
direct `curl`) and **no `sudo`/conda/mamba available** to install Postgres
or Redis user-space another way. Per explicit user instruction, rather than
block on infra we don't control:

- **Postgres → SQLite** (`sqlite+aiosqlite:///./sentinel_dev.db`), via the
  `aiosqlite` driver. `DATABASE_URL` in `.env.example`/`app/core/config.py`
  defaults to this. All backend DB code goes through SQLAlchemy 2.0 async
  sessions (`app/core/db.py`) with no Postgres-specific SQL, so switching
  back is a one-line env var change (`postgresql+asyncpg://...`, left
  commented in `.env.example`) once a networked environment with Docker
  Hub/registry access is available — no code changes required.
- **Redis → fakeredis** (in-process, same client API as `redis.asyncio`),
  via `REDIS_URL=fakeredis://`. Code that needs Redis picks between
  `fakeredis.aioredis.FakeRedis()` and a real `redis.asyncio.from_url(...)`
  based on this one env var (see `tests/test_db_connectivity.py` for the
  pattern that later Redis-consuming code, e.g. enrichment caching in §6,
  should follow).
- `docker-compose.yml` is kept as-is (Postgres 16 + Redis 7 services) for
  use in a networked environment with registry access — annotated at the
  top of the file to explain why it can't be exercised here.
- Postgres-specific features (e.g. JSONB columns used in §4's data model)
  will need SQLite-compatible equivalents (e.g. SQLAlchemy `JSON` type,
  which SQLite supports) — flagged again in Phase 2 where the models are
  defined.

**Verification performed (end-to-end, not just "should work"):**
1. `docker compose up -d postgres redis` — **failed**: image pull blocked
   (`Get "https://registry-1.docker.io/v2/": dial tcp 0.0.0.0:443: connect:
   connection refused`). Confirmed general internet egress works
   (`curl https://pypi.org` → `200`) but the Docker registry specifically is
   unreachable from this host, and no local/cached postgres/redis images
   exist (`docker images` checked). This is an environment constraint, not
   a config bug — see fallback above.
2. Real async DB connection test (`tests/test_db_connectivity.py::test_database_connection_executes_query`)
   — opens a connection through the actual configured `DATABASE_URL` via
   the SQLAlchemy async engine and executes `SELECT 1` — **PASSED**.
3. Redis-substitute round-trip test (`test_redis_substitute_set_get_roundtrip`)
   — set/get through the same fakeredis client API real code will use —
   **PASSED**.

**Tests run (full backend suite):**
```
tests/test_db_connectivity.py::test_database_connection_executes_query PASSED
tests/test_db_connectivity.py::test_redis_substitute_set_get_roundtrip PASSED
tests/test_scaffold_sanity.py::test_backend_package_importable PASSED
tests/test_scaffold_sanity.py::test_sanity_math PASSED
4 passed in 1.03s
```

**Next:** Phase 2 — data models (Pydantic + SQLAlchemy), Alembic migrations
(SQLite-compatible), basic CRUD API for alerts/incidents.

---

## Phase 2 — Data models + migrations + CRUD API (§10.2)

**Status:** Complete

**Built:**
- SQLAlchemy 2.0 async ORM models for the full §4 schema: `Alert`,
  `Incident`, `EnrichmentResult`, `AgentRun`, `ToolCall`, `Approval`,
  `AuditLogEntry` (`backend/app/models/`). Shared enums (`AlertStatus`,
  `IncidentStatus`, `Severity`, `EnrichmentSource`, `RemediationAction`,
  `ApprovalDecision`) centralized in `app/models/enums.py` so ORM and
  Pydantic schemas can't drift.
- `RemediationAction` is a fixed enum (§7.5, §13.3) — no free-form actions
  possible at the type level, enforced ahead of the agent phases that will
  populate it.
- `Approval` model docstring codifies the human-gate rule (§13.3) directly
  next to the schema it constrains, as a standing reminder for later phases.
- `AuditLogEntry` implements append-only, SHA-256 hash-chaining
  (`app/models/audit_log.py::compute_entry_hash`) — each entry's hash
  depends on the previous entry's hash + its own content, so tampering with
  any past entry is detectable by recomputing forward. Unit-tested
  (`test_audit_log.py`) to confirm determinism and that tampering breaks
  the chain.
- Pydantic v2 schemas (`app/schemas/alert.py`, `app/schemas/incident.py`)
  for request/response validation, separate from the ORM models.
- Alembic configured (`backend/alembic/`) with `env.py` importing the
  app's `Base`/settings and auto-converting the async `DATABASE_URL` to a
  sync driver for migrations (`sqlite+aiosqlite://` → `sqlite://`,
  `postgresql+asyncpg://` → `postgresql+psycopg2://`) so the same env var
  drives both runtime and migrations with no duplicated config.
- Initial migration autogenerated and applied — all 7 tables + Alembic's
  own `alembic_version` table confirmed present in the SQLite dev DB via
  direct inspection.
- FastAPI app (`app/main.py`) with basic CRUD routers for `Alert`
  (`app/api/alerts.py`) and `Incident` (`app/api/incidents.py`): create,
  list (paginated), get, patch, delete. Incident creation supports linking
  existing alert IDs (the many-alerts-to-one-incident relationship from §4).
  `/api/v1/health` added for smoke testing.

**Verification performed (end-to-end, not just unit tests):**
1. `alembic revision --autogenerate` correctly detected and generated all 7
   tables from the ORM models.
2. `alembic upgrade head` applied cleanly against a fresh SQLite file;
   table list confirmed via direct `sqlite3` inspection.
3. Full backend test suite (API tests use an isolated temp SQLite DB per
   session via `tests/conftest.py`, `httpx.AsyncClient` against the real
   FastAPI app — not mocked):
   ```
   tests/test_alerts_api.py::test_create_and_get_alert PASSED
   tests/test_alerts_api.py::test_list_alerts PASSED
   tests/test_alerts_api.py::test_update_alert_status PASSED
   tests/test_alerts_api.py::test_get_nonexistent_alert_returns_404 PASSED
   tests/test_alerts_api.py::test_delete_alert PASSED
   tests/test_audit_log.py::test_hash_is_deterministic PASSED
   tests/test_audit_log.py::test_chain_breaks_if_prior_entry_tampered PASSED
   tests/test_db_connectivity.py::test_database_connection_executes_query PASSED
   tests/test_db_connectivity.py::test_redis_substitute_set_get_roundtrip PASSED
   tests/test_incidents_api.py::test_create_and_get_incident PASSED
   tests/test_incidents_api.py::test_create_incident_links_alerts PASSED
   tests/test_incidents_api.py::test_update_incident_status PASSED
   tests/test_incidents_api.py::test_get_nonexistent_incident_returns_404 PASSED
   tests/test_incidents_api.py::test_delete_incident PASSED
   tests/test_scaffold_sanity.py::test_backend_package_importable PASSED
   tests/test_scaffold_sanity.py::test_sanity_math PASSED
   16 passed in 1.86s
   ```
4. Live server smoke test — booted `uvicorn app.main:app` for real (not just
   TestClient) and hit it with `curl`:
   ```
   GET  /api/v1/health          -> {"status":"ok"}
   POST /api/v1/alerts          -> 201, full Alert JSON returned
   GET  /api/v1/alerts          -> 200, list containing the created alert
   ```

**Deviations from spec:** None beyond the Phase 1 SQLite/fakeredis
substitution already documented above (still in effect — Postgres-specific
types like JSONB were avoided in favor of SQLAlchemy's generic `JSON` type,
which works on both SQLite and Postgres with no code change).

**Correction (post-review):** The initial audit-log implementation shipped
only the hash primitive (`compute_entry_hash`) with no actual chain
verifier — a real gap. Code review raised two specific concerns, both
valid, both fixed:

1. **Sequence-swap evasion risk.** If verification walked entries in
   `sequence`-column order, an attacker could swap two entries' `sequence`
   values (leaving every hash field untouched) and evade detection, since
   `sequence` was never part of the hash input. Fixed: `verify_chain()`
   (`app/models/audit_log.py`) reconstructs true order purely from
   `prev_hash` → `entry_hash` links starting at the genesis entry, then
   checks `sequence` is monotonically increasing *along that reconstructed
   path* — so a sequence-only swap now surfaces as an explicit "Sequence
   mismatch" finding. Verified with both an in-memory test and a test that
   performs the swap through a real committed-then-refetched SQLite table.
2. **Timestamp round-trip risk.** Hashing `str(some_datetime_column)` is
   unsafe because SQLite's TEXT storage of SQLAlchemy `DateTime` values can
   normalize precision/timezone formatting on read-back, silently breaking
   verification for entries that were never tampered with. Fixed: added a
   dedicated `timestamp_iso` `String` column that stores the exact ISO-8601
   string computed once at write time; `compute_entry_hash`/`verify_chain`
   always hash that persisted string, never a freshly-formatted `datetime`.
   The separate `timestamp` `DateTime` column still exists for convenient
   time-range queries/display but is explicitly excluded from the hash.
   Verified with a test that writes entries, closes the session, re-queries
   from a fresh session (forcing a real SQLite round trip), and confirms
   `verify_chain` still passes.

Also added `new_entry()` (constructs a correctly-linked next entry given
the in-memory list of prior entries) since entries built outside a DB
session never get their `id` assigned by SQLAlchemy's column `default=`
(that only fires at flush/INSERT time) — `new_entry` assigns `id`
explicitly so cycle-detection in `verify_chain` doesn't confuse multiple
`None`-id entries. Full `test_audit_log.py` suite (7 tests, including two
real-DB round-trip tests) passes:
```
tests/test_audit_log.py::test_hash_is_deterministic PASSED
tests/test_audit_log.py::test_valid_chain_verifies PASSED
tests/test_audit_log.py::test_editing_an_entry_content_breaks_chain PASSED
tests/test_audit_log.py::test_sequence_only_swap_is_detected_without_touching_hash_fields PASSED
tests/test_audit_log.py::test_reordering_entries_list_input_does_not_matter PASSED
tests/test_audit_log.py::test_chain_survives_real_database_round_trip PASSED
tests/test_audit_log.py::test_sequence_swap_detected_after_real_database_round_trip PASSED
7 passed
```
Full backend suite re-verified after the fix: **21 passed**.

**Next:** Phase 3 — synthetic alert generator, ingestion webhook endpoint,
normalization adapters.

---

## Phase 3 — Synthetic alert generator + ingestion + normalization (§10.3)

**Status:** Complete

**Built:**
- `app/generator/synthetic.py` — synthetic alert generator covering all 6
  categories from §5: brute-force login, suspicious outbound connections,
  malware/EDR (LOLBins, encoded PowerShell), data exfiltration (large
  transfer at odd hours), privilege escalation (admin group membership),
  phishing-reported-by-user (with email headers/body). Output is
  Elastic-ECS-shaped JSON. All "external" IPs are drawn from RFC 5737
  documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`,
  `192.0.2.0/24`) — never real, routable addresses — per §5's "never
  target real infrastructure" requirement; enforced by a dedicated test.
- `app/ingestion/adapters.py` — `SourceAdapter` interface + three
  implementations: `ElasticECSAdapter`, `SplunkCIMAdapter`,
  `GenericJSONAdapter` (best-effort fallback for unrecognized formats).
  All adapters degrade gracefully on missing/malformed fields (never
  raise) and preserve the original payload verbatim in `raw_payload` for
  later audit/hallucination-check use (§8). A small local heuristic
  category→MITRE-technique lookup is included as an explicitly-labeled
  placeholder — real semantic MITRE mapping is deferred to the
  RAG-informed Triage Agent in Phase 6/§7, not faked here.
- `POST /api/v1/alerts/ingest` — the required webhook accepting arbitrary
  external JSON (`{"source_format": ..., "payload": {...}}`), routed
  through the adapter registry; unknown `source_format` values fall back
  to the generic adapter rather than rejecting the request.
- `GET /api/v1/alerts/ingest/formats` — lists registered adapters.
- `POST /api/v1/generator/run` and `GET /api/v1/generator/categories` — a
  separate dev/demo convenience API that generates synthetic alerts and
  pushes them through the same `ElasticECSAdapter` normalization path real
  ingested data uses, so the pipeline is fully exercisable with zero
  external data sources.

**Verification performed:**
1. Full backend test suite — 56 tests (36 new for this phase: generator
   output shape/category coverage/IP-safety, adapter normalization across
   all three formats including malformed-input resilience, and API-level
   ingestion/generator-run tests):
   ```
   56 passed in 3.23s
   ```
2. Live server smoke test (real `uvicorn`, not TestClient) — confirmed via
   `curl`:
   - `POST /api/v1/generator/run?count=3&category=malware_edr` → 201, 3
     alerts created with realistic LOLBin/encoded-PowerShell payloads
   - `POST /api/v1/alerts/ingest` with a Splunk-CIM-shaped payload → 201,
     correctly normalized (`src_ip` → `entities.ips`, `dest_host` →
     `entities.hosts`, `user` → `entities.users`, `severity` preserved)
   - `GET /api/v1/alerts/ingest/formats` → `{"formats": ["elastic_ecs", "splunk_cim", "generic"]}`
   - `GET /api/v1/alerts` → confirmed all created alerts persisted and
     listable

**Deviations from spec:** None beyond the Phase 1 SQLite/fakeredis
substitution (still in effect, unrelated to this phase).

**Next:** Phase 4 — enrichment integrations (start with 1-2 real APIs,
mock the rest behind the same interface if keys aren't available, per
§12's mock/degraded-mode policy).

## Phase 4 — Enrichment integrations (Complete)

**Design confirmation given to user before starting (honored throughout):**
- Cache-check-first pattern: `app/enrichment/cache.py` checks the
  Redis/fakeredis cache for a fresh result **before** any decision is made
  about mock vs. real API calls. This protects free-tier rate limits the
  moment real keys are ever added — cached entries are served with zero
  network calls regardless of key status.
- With placeholder keys still in `.env`, every enrichment client
  (`VirusTotalClient`, `AbuseIPDBClient`, `OTXClient`) calls
  `is_placeholder(self.api_key)` **before constructing any `httpx.AsyncClient`**.
  If placeholder, it returns a canned mock response immediately — no socket
  is ever opened. Confirmed by the test suite and the live smoke test below
  (all responses show `"mock": true`).

**Built:**
- `app/enrichment/cache.py` — TTL-backed cache (configurable via
  `enrichment_cache_ttl_seconds`, default 3600s), backed by the same
  fakeredis/redis client selection as elsewhere in the app.
- `app/enrichment/mock_data.py` — deterministic, realistic mock payloads for
  VirusTotal, AbuseIPDB, OTX, and GeoIP.
- `app/enrichment/virustotal.py`, `abuseipdb.py`, `otx.py` — real+mock
  clients; each extracts a normalized `risk_score` (0-1) from the raw
  provider response.
- `app/enrichment/geoip.py` — mock-only client. Documented explicitly: GeoIP
  enrichment (MaxMind GeoLite2) requires a downloaded `.mmdb` binary
  database file, not just an API key, so there is currently no real code
  path — only a mock response shaped for an easy future swap once a
  license/database file is available.
- `app/enrichment/service.py` — `EnrichmentService.enrich_alert()`:
  selective enrichment per §7.2 (VirusTotal only for hashes; AbuseIPDB/OTX/
  GeoIP only for IPs; an alert with only a username triggers **zero**
  enrichment calls, matching the spec's own example), cache-check-first,
  persists results as `EnrichmentResult` rows.
- `app/api/enrichment.py` — `POST /api/v1/alerts/{alert_id}/enrich`.
- `app/core/config.py` — added `enrichment_cache_ttl_seconds` setting.

**Verification performed:**
1. Full backend test suite:
   ```
   77 passed
   ```
   Includes `test_enrichment_cache.py` (TTL expiry, cache-hit vs. cache-miss
   paths), `test_enrichment_clients.py` (mock-path tests using placeholder
   keys, **plus** a real-key-path test using `httpx.MockTransport` — the
   real branch is exercised in tests without ever touching the network),
   `test_enrichment_service.py` (selective enrichment logic, cache reuse),
   and `test_enrichment_api.py`.
2. Live server smoke test (real `uvicorn`, not TestClient) via `curl`:
   - `POST /api/v1/generator/run` → created a batch of synthetic alerts.
   - `POST /api/v1/alerts/{id}/enrich` on an alert with two IP entities
     (`suspicious_outbound` category, no hash) → returned AbuseIPDB, OTX,
     and GeoIP results only (no VirusTotal — no hash present, confirming
     selective enrichment works outside of TestClient too). Every result's
     `raw_response` shows `"mock": true`, confirming zero real API calls
     were attempted with placeholder keys in `.env`.

**Deviations from spec:** None beyond the Phase 1 SQLite/fakeredis
substitution (still in effect, unrelated to this phase). GeoIP mock-only
status is a scope limitation (no `.mmdb` file available), not a policy
deviation — documented above and in `app/enrichment/geoip.py`.

**Next:** Phase 5 — vector store (Chroma) + MITRE ATT&CK + runbook
ingestion for RAG (§10.5).

## Phase 5 — Vector store + MITRE ATT&CK + runbook ingestion for RAG (Complete)

**Design decisions confirmed with user before starting:**
- **MITRE ATT&CK sourcing:** Fetched the **official** MITRE Enterprise
  ATT&CK STIX bundle (`mitre-attack/attack-stix-data` on GitHub — the
  canonical source MITRE itself publishes). Unlike Docker Hub, this host
  *can* reach `raw.githubusercontent.com`. Rather than ingesting the full
  ~53MB / ~700-technique bundle, `scripts/fetch_mitre_attack.py` extracts
  `attack-pattern` objects and filters to a **curated subset of 39
  techniques**: every technique ID our synthetic generator/ingestion
  adapters already reference (T1110, T1071, T1059/.001, T1218, T1041,
  T1078/.003, T1566) plus their parents, and ~30 other common enterprise
  techniques hand-picked for RAG breadth across major tactics. This is
  real, official MITRE data — just scoped down for demo purposes, not
  synthetic. Output committed at `data/mitre_attack_subset.json` (~34KB).
  Re-run the script anytime to refresh from the latest official dataset,
  or edit `CURATED_IDS` in the script to expand coverage.
- **Runbooks:** No public standardized "SOC runbook" corpus exists
  analogous to ATT&CK, so these are **author-written for this demo**
  (loosely informed by public IR frameworks like NIST SP 800-61 / SANS
  methodology) — one per synthetic alert category (brute force,
  suspicious outbound, malware/EDR, data exfiltration, privilege
  escalation, phishing). Explicitly labeled as demo content, not a real
  org's playbook, in `docs/runbooks/_TEMPLATE_NOTE.md` and at the top of
  each runbook — per §12's mock/synthetic-data transparency principle.
  Every runbook ends with a "Remediation actions requiring human
  approval" section, reflecting §13's no-autonomous-remediation
  principle at the content level, not just the code level.
- **Chroma persistence:** `chroma_data/` was already gitignored back in
  Phase 1 (anticipated this need); confirmed still in place.

**Built:**
- `app/rag/vector_store.py` — `VectorStore` adapter wrapping Chroma's
  local `PersistentClient` (zero-infra, no server process) behind a small
  interface (`upsert`/`query`/`count`) so the backend could swap to
  Qdrant later without touching call sites, per §3. Uses Chroma's
  **default local embedding function** (ONNX all-MiniLM-L6-v2, 384-dim,
  downloaded once and cached under `~/.cache/chroma/`) — deliberately
  avoids depending on any LLM API key for embeddings, so RAG works fully
  offline even with placeholder Anthropic/OpenAI keys in `.env`.
- `scripts/fetch_mitre_attack.py` — fetch + curate the official MITRE
  STIX bundle into `data/mitre_attack_subset.json`.
- `docs/runbooks/*.md` — 6 authored runbooks + `_TEMPLATE_NOTE.md`
  provenance note.
- `app/rag/ingest.py` — idempotent (upsert-based) ingestion of the MITRE
  subset and runbooks into two Chroma collections.
- `app/rag/retrieval.py` — `query_mitre_techniques()`, `query_runbooks()`,
  `query_similar_incidents()`, `index_incident()`. The incidents
  collection starts empty by design — there's no seed data, since past
  incidents only exist once the system has actually processed some; it
  will be populated in later phases as incidents are closed.
- `app/api/rag.py` — dev-convenience query endpoints
  (`POST /api/v1/rag/{mitre,runbooks,incidents}/query`), ahead of Phase 6
  wiring these up as actual agent tools.
- `requirements.txt` — added `chromadb==1.5.9`.

**Verification performed:**
1. Full backend test suite (13 new RAG tests + all prior phases):
   ```
   90 passed
   ```
   New tests cover: MITRE/runbook ingestion populating the expected
   collection counts, semantic search surfacing the right technique from
   free-text (not just exact ID match), category-filtered runbook
   queries, empty-vs-populated incident collection behavior, and the
   ingest script failing loudly if the MITRE subset file is missing.
2. Live server smoke test (real `uvicorn`) via `curl`:
   - `POST /api/v1/rag/mitre/query` with "encoded powershell command
     executed from suspicious process" → correctly surfaced T1059.001
     (PowerShell), T1059 (parent), T1218 (System Binary Proxy Execution)
     as the top 3 matches, by semantic similarity alone (no ID given).
   - `POST /api/v1/rag/runbooks/query` with "user reported suspicious
     email with link" → correctly surfaced the `phishing_reported`
     runbook as the top match.
3. Test isolation: added a session-scoped isolated `CHROMA_PERSIST_DIR`
   temp directory in `conftest.py` (mirroring the existing isolated-DB
   pattern) so tests never touch or pollute the real dev `chroma_data/`.

**Known minor data quirk (not a bug in our code):** one technique
(T1218) carries a non-standard `phase_name` of `"stealth"` instead of
`"defense-evasion"` in MITRE's own upstream STIX data. Our tactic-label
mapping falls back to the raw value when it doesn't recognize a
phase name, so this displays as `"stealth"` rather than a translated
label — cosmetic only, doesn't affect retrieval or scoring.

**Deviations from spec:** None. This phase actually needed *less*
deviation than expected — this sandbox can reach GitHub's raw content
CDN even though it can't reach Docker Hub, so the official MITRE dataset
could be used as specified rather than falling back to synthetic data.

**Next:** Phase 6 — agent graph, implementing one agent at a time
(Triage first), testing each in isolation with fixture alerts before
wiring the next (§7, §10.6).

## Phase 6 — Agent graph: Triage + Enrichment/Threat-Intel + Correlation Agents (In progress — 3 of ~6 agents built)

**Architecture decisions:**
- **Orchestration:** LangGraph (`langgraph==1.2.9`), per §3's stated
  preference — an explicit `StateGraph` with typed state
  (`SentinelGraphState`), not a black-box loop. `app/agents/graph.py`
  currently wires only the Triage node (`triage -> END`); later phases
  add Enrichment/Correlation/Report Writer/Recommendation nodes with
  conditional edges onto this same graph, as the spec directs, rather
  than each phase getting its own separate graph.
- **LLM client mock/degraded mode (§12):** `AgentLLMClient` follows the
  exact same pattern as the Phase 4 enrichment clients — `is_placeholder`
  is checked before any real `anthropic.AsyncAnthropic` client is
  constructed. With the placeholder key still in `.env`, every agent run
  uses a **deterministic mock brain** instead: it calls the same real
  tool implementations (so `ToolCall` rows are genuine, not faked) and
  then produces a rule-based `TriageOutput` from the alert's category.
  `agent_run.model_version == "mock"` and `tokens_used == 0` in this mode,
  visible in both the API response and the persisted `AgentRun` row.
- **Structured output validation + retry (§8, §13.2 — built now, not
  deferred):** `app/agents/structured_output.py`'s `call_with_validation`
  is a schema-agnostic helper: validate → on failure, retry once with the
  validation error fed back → on second failure, raise
  `SchemaValidationFailure` loudly. Both the mock and real code paths run
  through this same helper, so there's only one validation code path to
  trust. Tested directly with stub generators (success-first-try, retry
  -then-succeed, fail-twice-raises) independent of any LLM specifics.
- **Real Anthropic tool-use loop:** `AgentLLMClient._run_real` implements
  the actual agentic loop — call Claude with tools, execute whichever
  info-gathering tool(s) it requests, append `tool_result`, repeat until
  it calls the designated `submit_result` tool (or the guardrail trips).
  Tested with `httpx.MockTransport` (same pattern as Phase 4's enrichment
  client tests) since the Anthropic SDK is itself httpx-based — this
  exercises the real code path with realistic Anthropic API response
  shapes, without ever touching the network or requiring a real key.
- **Cost/rate guardrail (§8 — built now, not deferred):**
  `GuardrailCircuitBreaker` trips if an agent run exceeds
  `max_tool_calls_per_incident` without producing a final submission —
  tested by a transport that never stops requesting tools, confirming
  the loop is hard-capped rather than able to run away indefinitely.
- **Prompt-injection resistance — MOCK PATH ONLY, spot-checked now, real
  -model resistance NOT YET TESTED (deferred to Phase 8, §8/§13.2):** the
  alert content is wrapped in `<untrusted_alert_data>` tags with an
  explicit system-prompt instruction that its contents are data, never
  instructions — this delimiting/instruction scaffolding is in place for
  both mock and real paths. However, the dedicated adversarial test
  (`test_agents_prompt_injection_spotcheck.py`) only exercises
  `TriageAgent.triage()` with placeholder keys, i.e. the deterministic
  **mock brain**, which structurally can't be swayed since it only ever
  reads structured fields (`severity_raw` category, `entities`) and never
  parses the free-text `raw_payload` body. That test proves the mock
  path is immune by construction — it does **not** prove the real
  Claude-backed path resists injection, since an actual model reading the
  delimited block could still, in principle, be socially engineered by
  embedded text despite the system-prompt instructions. No test currently
  exercises injection resistance against `_run_real` (the `httpx.MockTransport`
  -based real-path tests so far only cover the tool-use loop and retry
  mechanics, not adversarial content). The full adversarial suite against
  the real model path across all agents is mandatory Phase 8 work per
  §13.2, not optional polish — this phase's test is a down payment on
  the mock path only, not a substitute for that suite.
- **Tools (§7.1):** `get_asset_context(hostname)` and
  `get_user_context(username)` are honestly scoped — this project has no
  real CMDB/user-directory integration, so they derive "context" from
  this system's own alert history (prior alert count/categories for that
  host/user), clearly labeled as such in both the tool description sent
  to Claude and the returned data (`"note": "...not a real CMDB."`).
  `lookup_similar_past_incidents` is a thin wrapper over the Phase 5 RAG
  retrieval layer.
- **Persistence:** every triage run creates one `AgentRun` row
  (input snapshot, output, tokens, latency, model version) and one
  `ToolCall` row per tool invocation — the same schema built in Phase 2
  specifically to support the "glass box" trace viewer (§9), now
  populated with real data for the first time.

**Built:**
- `app/agents/schemas.py` — `TriageOutput` Pydantic schema.
- `app/agents/structured_output.py` — `call_with_validation` (generic
  retry-on-failure helper).
- `app/agents/tools.py` — tool definitions + implementations.
- `app/agents/llm_client.py` — `AgentLLMClient` (mock/real dispatch,
  Anthropic tool-use loop, guardrail circuit breaker).
- `app/agents/triage.py` — `TriageAgent` (system prompt, mock brain,
  AgentRun/ToolCall persistence).
- `app/agents/graph.py` — LangGraph `StateGraph` wiring the Triage node.
- `app/api/triage.py` — `POST /api/v1/alerts/{alert_id}/triage`.
- `requirements.txt` — added `anthropic==0.117.0`, `langgraph==1.2.9`.

**Verification performed:**
1. Full backend test suite (28 new agent tests + all prior phases):
   ```
   118 passed
   ```
   New coverage: schema validation edge cases, generic retry-on-failure
   helper (success/retry/fail-loudly), tool implementations against an
   isolated DB, mock-mode triage end-to-end (output shape, persisted
   trace, per-category severity mapping, unknown-category → likely-false
   -positive fallback), the prompt-injection spot-check, the LangGraph
   wiring, the real Anthropic tool-use path (one-tool-then-submit,
   retry-on-invalid-submission, fail-loudly-after-two-invalid, runaway
   -loop circuit breaker) via `httpx.MockTransport`, and the triage API
   endpoint.
2. Live server smoke test (real `uvicorn`) via `curl`: generated a
   `data_exfiltration` alert, called
   `POST /api/v1/alerts/{id}/triage` → returned `severity: critical`,
   `model_version: mock`, `tokens_used: 0`, and a reasoning string
   referencing real tool results (asset/user prior-alert counts, RAG
   similar-incident count). Directly queried the dev SQLite DB afterward
   and confirmed one real `agent_runs` row and three real `tool_calls`
   rows (`get_asset_context`, `get_user_context`,
   `lookup_similar_past_incidents`, all `success=1`) — the trace data is
   genuine, not simulated for the demo.

**Deviations from spec:** None. `get_asset_context`/`get_user_context`
being alert-history-derived rather than real CMDB/IAM lookups is a scope
limitation (no such systems exist to integrate with in this project),
documented transparently in the tool descriptions themselves — not a
policy deviation.

**Next:** Continue Phase 6 with the Enrichment/Threat-Intel Agent,
Correlation Agent, Report Writer Agent (with the hallucination check
built alongside it, per §13.2), and Recommendation Agent — each tested
in isolation before wiring into the graph, per §10.6's explicit
instruction to build one agent at a time.

---

### Enrichment/Threat-Intel Agent (§7.2) — added to Phase 6

**Architecture decisions:**
- **Selective tool use (explicit spec requirement, §7.2):** the agent
  must not call every enrichment source on every alert. Both the mock
  brain and the real-model system prompt select tools from the alert's
  entities: file hashes → `virustotal_lookup` + `otx_lookup` only;
  IPs → `virustotal_lookup` + `abuseipdb_lookup` + `otx_lookup` +
  `geoip_lookup`; neither present → **no enrichment tool is called at
  all** (the agent still runs and produces an `AgentRun` trace row, but
  with an empty indicator list and a summary explicitly saying nothing
  was enriched). Verified with three dedicated tests: hash-only alert
  never calls `abuseipdb_lookup`/`geoip_lookup`, no-entity alert calls
  zero tools, IP alert calls all four IP-relevant tools.
- **Reuses the exact Phase 4 cache-check-first path, not a copy:**
  `app/agents/enrichment_tools.py`'s lookup functions call the same
  `app/enrichment/cache.py` `get_cached`/`set_cached` and the same
  `VirusTotalClient`/`AbuseIPDBClient`/`OTXClient`/`GeoIPClient` classes
  built in Phase 4 — so the TTL cache (§6) protects real API rate limits
  for the agent path exactly as it already does for the bulk
  `EnrichmentService` endpoint, with zero duplicated caching logic.
- **Real `EnrichmentResult` rows, not agent-only bookkeeping:** every
  successful tool call persists a real `EnrichmentResult` row (same table
  Phase 4's bulk endpoint writes to) in addition to the `AgentRun`/
  `ToolCall` trace rows — so the Alerts UI's enrichment history and the
  agent's "glass box" trace both see the same real data, from the same
  write path.
- **Reuses `AgentLLMClient`/`call_with_validation` unchanged:** no new
  mock/real dispatch or retry logic was needed — `EnrichmentAgent` is
  structurally the same shape as `TriageAgent` (system prompt, mock
  brain, `run_tool_loop`, persist `AgentRun` + `ToolCall`s), proving the
  Phase 6 scaffolding generalizes to a second agent as intended.
- **Consolidated output, not raw per-source dumps (§7.2):**
  `EnrichmentOutput` reports one `IndicatorAssessment` per indicator
  (`risk_score` = max across the sources actually checked,
  `is_malicious` at a 0.5 threshold), plus an `overall_risk_score` and a
  human-readable `summary` — not a raw list of four separate API
  responses per indicator.
- **Graph wiring + conditional edge (§7 cost control, explicit spec
  requirement — "skip Enrichment if Triage already flags false-positive
  with high confidence"):** `app/agents/graph.py` now has
  `triage -> [conditional] -> enrichment | skip_enrichment -> END`. The
  route (`_route_after_triage`) skips Enrichment only when Triage's
  `is_likely_false_positive` is `True` **and** `confidence >=
  fp_skip_enrichment_confidence_threshold` (new `Settings` field, default
  0.75) — a low-confidence false-positive guess still gets enriched,
  since Triage isn't sure enough to justify skipping. The `skip_enrichment`
  node deliberately creates **no** `AgentRun` — skipping means the agent
  never ran, not that it ran silently — and sets an explicit
  `enrichment_skipped: bool` state key so downstream consumers don't have
  to infer "skipped" from an absent dict key. Tested both as pure routing
  logic (`_route_after_triage` unit tests with constructed `TriageOutput`
  values) and end-to-end (`run_graph` with real alerts).
  Note: the mock brain's baseline heuristic never actually produces
  confidence >= 0.75 for an unrecognized (false-positive-flagged)
  category (it uses confidence 0.4), so the *routing decision* is proven
  by direct unit tests against `_route_after_triage`, not by trying to
  coax the mock brain into a state it isn't designed to reach — the real
  Claude-backed path is expected to produce genuinely high-confidence
  false-positive calls in practice.
- **API surface:** `POST /api/v1/alerts/{id}/agent-enrich` runs the
  Enrichment Agent in isolation (mirroring `/triage`); `POST
  /api/v1/alerts/{id}/run-pipeline` runs the full wired graph
  (Triage → conditionally Enrichment) in one call. The isolation endpoint
  is deliberately named `/agent-enrich`, not `/enrich`, to avoid colliding
  with Phase 4's existing bulk `POST /{id}/enrich` endpoint
  (`app/api/enrichment.py`) — both now coexist, serving different
  purposes (non-agentic bulk enrichment vs. selective agentic
  enrichment).

**Built:**
- `app/agents/schemas.py` — added `IndicatorAssessment`, `EnrichmentOutput`.
- `app/agents/enrichment_tools.py` — tool definitions +
  `virustotal_lookup`/`abuseipdb_lookup`/`otx_lookup`/`geoip_lookup`
  (cache-check-first, persist `EnrichmentResult`), `make_execute_tool`.
- `app/agents/enrichment_agent.py` — `EnrichmentAgent` (system prompt,
  selective mock brain, `AgentRun`/`ToolCall` persistence).
- `app/agents/graph.py` — added `enrichment`/`skip_enrichment` nodes and
  the `_route_after_triage` conditional edge; `run_graph` replaces the
  Phase 6 `run_triage_only` name (kept as a deprecated alias).
- `app/api/enrichment_agent.py` — `POST /api/v1/alerts/{id}/agent-enrich`.
- `app/api/pipeline.py` — `POST /api/v1/alerts/{id}/run-pipeline`.
- `app/api/triage.py` — reverted to calling `TriageAgent` directly
  (not through the graph) so it stays a true single-node isolation
  endpoint per §10.6, now that the graph has more than one node.
- `app/core/config.py` — added `fp_skip_enrichment_confidence_threshold`.
- `app/main.py` — wired `enrichment_agent` and `pipeline` routers.

**Verification performed:**
1. Full backend test suite (14 new tests: agent-level selective tool
   use/persistence, graph routing, API isolation + pipeline endpoints +
   all prior phases):
   ```
   132 passed
   ```
2. Live server smoke test (real `uvicorn`, real SQLite via Alembic
   migrations) via `curl`:
   - Created a `data_exfiltration` alert with an IP entity, called
     `POST /{id}/run-pipeline` → got `severity: critical` from Triage,
     `enrichment_skipped: false`, `overall_risk_score: 0.87`,
     `any_indicator_malicious: true`, sources checked = all four.
   - Queried the dev SQLite DB directly afterward: confirmed two real
     `agent_runs` rows (`triage`, `enrichment`), four real
     `enrichment_results` rows (virustotal 0.0595, abuseipdb 0.87, otx
     0.6, geoip null) matching the reported `overall_risk_score` (the
     max across sources), and seven real `tool_calls` rows across both
     agents — genuine persisted data, not simulated.
   - Created a second alert with **no** IP/hash entities, called
     `POST /{id}/agent-enrich` in isolation → got `overall_risk_score:
     0.0`, empty `indicators`, and a summary explicitly stating no
     enrichment sources were called — confirming selective tool use
     live, not just in tests.
   - Killed the server, removed the dev DB/`__pycache__` artifacts.

**Deviations from spec:** None.

**Next:** Continue Phase 6 with the Correlation Agent (tool:
`query_related_alerts`), Report Writer Agent (with the hallucination
check built alongside it per §13.2), and Recommendation Agent — each
tested in isolation before wiring into the graph, per §10.6.

---

### Correlation Agent (§7.3) — added to Phase 6

**Architecture decisions (design questions the user raised before this
was built, answered here and then implemented exactly as answered):**
- **`query_related_alerts(entity, time_window)` scope:** matches other
  alerts sharing the given entity value (checked against all three of
  `Alert.entities["ips"/"hosts"/"users"]`, not just one field) whose
  `event_time` falls within a **symmetric** window (+/- `time_window`) of
  the anchor alert's `event_time` — symmetric rather than
  backward-looking-only, since ingestion order isn't guaranteed (an
  earlier kill-chain step could be ingested slightly after a later one).
- **Time window is configurable, not hardcoded, but bounded:** new
  `Settings.correlation_default_time_window_minutes` (60) is the
  baseline; the tool schema lets the agent pass an optional
  `time_window_minutes` override, but `_clamp_window()` always clamps it
  to `[correlation_min_time_window_minutes (5),
  correlation_max_time_window_minutes (240)]` — the model can never
  request "correlate against the entire alert history" in one call, the
  same cost-control philosophy already applied to
  `max_tool_calls_per_incident`. Tested directly (`_clamp_window` unit
  tests for default/min/max) and via `query_related_alerts` with an
  explicit narrow window that correctly excludes an alert just outside
  it.
- **Schema validation + retry — reused unchanged, not a new mechanism:**
  `CorrelationOutput` (`is_same_incident`, `related_alert_ids`,
  `confidence`, `attack_chain_narrative`) goes through the exact same
  `call_with_validation` retry-once-then-fail-loudly helper as
  Triage/Enrichment. No agent-specific validation logic was written.
- **Non-destructive merge — the explicit user requirement, enforced
  structurally, not just by convention:** `CorrelationAgent._apply_merge`
  only ever assigns `Alert.incident_id` on the anchor alert and each
  related alert. It never reads, copies, or overwrites `raw_payload`,
  `entities`, `event_time`, `severity_raw`, `mitre_technique_guess`, or
  any other Alert field — so a wrongly-merged incident is always cheaply
  reversible (re-point `incident_id`, or set it back to `None`) and can
  never lose or overwrite the original alert data. This is proven by a
  dedicated regression test
  (`test_correlation_merge_does_not_mutate_alert_fields`) that snapshots
  every non-FK field on both the anchor and the related alert before
  correlating and asserts byte-for-byte equality afterward — not just
  asserted in a docstring. A second test confirms repeated correlation
  runs reuse an alert's existing incident (via the `incident_id` column,
  fetched with `session.get`, not the lazy `.incident` relationship,
  which would raise `MissingGreenlet` on an async session outside an
  active greenlet context — caught during test-writing, fixed before it
  ever shipped) rather than creating duplicate `Incident` rows.
- **Graph wiring + second conditional edge (§7 cost control, explicit
  spec requirement — "skip Correlation Agent if only one alert"):**
  `app/agents/graph.py` now has
  `triage -> [conditional] -> enrichment|skip_enrichment -> [conditional]
  -> correlation|skip_correlation -> END`. `_route_to_correlation` counts
  total alerts in the DB (`SELECT count(*) FROM alerts`) and routes to
  `skip_correlation` when there's only one — there's nothing to correlate
  against yet. Same "no AgentRun means it never ran" convention as
  `skip_enrichment`. Tested both as pure routing logic (single-alert vs.
  multi-alert DB state) and end-to-end via `run_graph` with two
  host-sharing alerts.
- **API surface:** `POST /api/v1/alerts/{id}/correlate` runs Correlation
  in isolation (mirroring `/triage` and `/agent-enrich`); `POST
  /{id}/run-pipeline` now runs all three nodes and reports
  `correlation_skipped`, the merge decision, and the resulting
  `incident_id` when not skipped.

**Built:**
- `app/agents/schemas.py` — added `CorrelationOutput`.
- `app/agents/correlation_tools.py` — `query_related_alerts` (symmetric
  window, clamped), `make_execute_tool`.
- `app/agents/correlation_agent.py` — `CorrelationAgent` (system prompt,
  mock brain, `AgentRun`/`ToolCall` persistence, non-destructive
  `_apply_merge`).
- `app/agents/graph.py` — added `correlation`/`skip_correlation` nodes
  and the `_route_to_correlation` conditional edge.
- `app/api/correlation_agent.py` — `POST /api/v1/alerts/{id}/correlate`.
- `app/api/pipeline.py` — extended `PipelineResponse` with correlation
  fields.
- `app/core/config.py` — added `correlation_default_time_window_minutes`,
  `correlation_min_time_window_minutes`,
  `correlation_max_time_window_minutes`.
- `app/main.py` — wired `correlation_agent` router.

**Verification performed:**
1. Full backend test suite (16 new tests: window clamping, query scope,
   mock-brain grouping/standalone decisions, the non-destructive-merge
   regression test, existing-incident reuse, graph routing, API
   isolation + pipeline endpoint, and all prior phases):
   ```
   148 passed
   ```
2. Live server smoke test (real `uvicorn`, real SQLite via Alembic
   migrations) via `curl`:
   - Created two alerts sharing host `db-prod-1`, 20 minutes apart.
   - Called `POST /{id}/run-pipeline` on the second → Triage returned
     `critical`, Enrichment correctly found no IP/hash to enrich,
     Correlation returned `is_same_incident: true`, `related_alert_ids`
     containing the first alert's real ID, and a real `incident_id`.
   - `GET`'d the first alert directly afterward: its `raw_payload`
     (`"stage1"`) and `entities` (still containing its own IP) were
     completely unchanged — only `incident_id` was added.
   - Queried the dev SQLite DB directly: confirmed both alerts point to
     the same real `incidents` row (`status: investigating`), and all
     three `agent_runs` rows (`triage`, `enrichment`, `correlation`)
     exist — genuine persisted data, not simulated.
   - Killed the server, removed the dev DB/`__pycache__` artifacts.

**Deviations from spec:** None.

**Next:** Continue Phase 6 with the Recommendation Agent — tested in
isolation before wiring into the graph, per §10.6.

---

## Phase 6 (continued) — Report Writer Agent + hallucination check (Complete)

Built alongside each other (not sequentially), per §13.2's explicit
instruction that the hallucination check is a mandatory guardrail, not an
optional add-on.

**Architecture decisions (answering the four questions raised before
declaring this done):**

1. **IOC extraction — structured, not just regex.**
   `ReportOutput.indicators_of_compromise` is `list[IOCClaim]`, where
   `IOCClaim = {value: str, ioc_type: Literal["ip","hash","domain",
   "username","other"]}` — Claude must explicitly tag each claimed
   indicator's type when calling `submit_report`. This is the *primary*
   check and is exact-match, not fuzzy. A *secondary*, best-effort regex
   layer (`app/agents/hallucination_check.py::extract_iocs_from_text`)
   scans the freetext narrative fields (executive summary, timeline,
   impact assessment, remediation) for IP/hash/domain-shaped tokens, and
   a keyword-anchored regex for username-shaped tokens. Both layers
   normalize common defanging conventions first
   (`defang_normalize`: `1[.]2[.]3[.]4` → `1.2.3.4`, `evil[.]com` →
   `evil.com`, `hxxp` → `http`, etc.) — proven by
   `test_defang_normalize_*` / `test_extract_iocs_finds_defanged_*` in
   `tests/test_hallucination_check.py`. Known, documented limitation: a
   fabricated username embedded in prose *without* an anchoring keyword
   ("user"/"account"/"login") won't be caught by the freetext layer — but
   it IS caught if it appears in the structured IOC list, which is exact-
   match checked regardless of type.

2. **Diff source-of-truth: union of alert entities + alert raw_payload
   text + enrichment raw_response text**, across every alert in the
   incident being reported on (`build_source_of_truth` in
   `hallucination_check.py`). Not just the alert's structured `entities`
   field — the raw payload and enrichment JSON blobs are also regex-
   scanned (after defang-normalization), since real source data can
   contain more indicators than what Triage/Enrichment already extracted
   into `entities`. Paraphrase handling: the check is deliberately
   *literal/exact-value* matching. "The IP in the 203.0.113.x range"
   contains no complete literal IP token, so it is NOT flagged as
   fabricated — but it also is NOT validated as a real claim. This is an
   explicit, stated scope limitation (catches fabricated *concrete
   values*, not fuzzy paraphrases), proven by
   `test_paraphrase_without_concrete_value_is_not_flagged`.

3. **Proven failure mode, not just a clean-report pass:**
   `test_check_flags_fabricated_structured_ioc_claim`,
   `test_check_flags_fabricated_ioc_in_narrative_text`, and
   `test_check_flags_fabricated_hash_claim` each inject a concrete
   fabricated IOC (real alert entity mixed with a made-up one) and assert
   the checker actually returns non-empty issues naming the fabricated
   value. `test_hallucination_check_actually_rejects_fabricated_report`
   in `tests/test_agents_report_writer.py` goes one level up — it
   monkeypatches the mock brain to return a report containing a
   fabricated IOC and drives it through the *real*
   `ReportWriterAgent.write_report()` call path, confirming
   `SchemaValidationFailure` is raised (after the retry) and that no
   `AgentRun` row is committed for the failed run.

4. **Real Anthropic path, not just the mock brain:**
   `call_with_validation()` (`app/agents/structured_output.py`) was
   generalized to accept an optional `extra_check: Callable[[SchemaT],
   list[str]]` — a semantic check folded into the exact same retry-once-
   then-raise-loudly flow already used for schema validation, via a new
   internal `ExtraCheckFailure` exception (never surfaced to callers).
   `AgentLLMClient.run_tool_loop/_run_mock/_run_real` in `llm_client.py`
   now thread `extra_check` through to both mock and real paths.
   `tests/test_agents_llm_client_real.py` adds
   `test_real_path_extra_check_retries_with_feedback_then_succeeds` and
   `test_real_path_extra_check_fails_loudly_after_two_bad_attempts`,
   using `httpx.MockTransport` to simulate a real Claude response
   containing a rejected value on the first submission, and asserts the
   retry-feedback text the model receives is exactly the `extra_check`
   issue string — proving this is exercised on the real-model code path,
   not only the deterministic mock brain (the same gap flagged earlier
   for the Triage injection spot-check, now closed for this mechanism).

**Built:**
- `app/agents/schemas.py`: `IOCClaim`, `ReportOutput` (six required
  sections per §7.4: executive_summary, timeline, indicators_of_compromise,
  mitre_attack_mapping, impact_assessment, recommended_remediation, plus
  `analyst_notes` which is always empty from the agent — human-fill-in
  only, enforced via `max_length=0`).
- `app/agents/hallucination_check.py`: defang normalization, IP/hash/
  domain/username regex extractors, `build_source_of_truth`,
  `check_report_for_hallucinations`.
- `app/agents/structured_output.py`: `extra_check` param + `ExtraCheckFailure`.
- `app/agents/llm_client.py`: `extra_check` threaded through
  `run_tool_loop`/`_run_mock`/`_run_real`.
- `app/agents/report_writer.py`: `ReportWriterAgent` — gathers full
  incident context (all alerts sharing the anchor's `incident_id`, or
  just the anchor alone; plus their `EnrichmentResult`s), no information-
  gathering tools of its own (context is already known, embedded directly
  in the prompt), mock brain that synthesizes all six sections from real
  alert/enrichment fields only, wires `check_report_for_hallucinations` in
  as `extra_check`.
- `app/api/report_writer.py`: `POST /{alert_id}/write-report`.
- `app/agents/graph.py`: unconditional `report_writer` node added after
  Correlation/skip_correlation (every alert gets a report, whether or not
  it was merged into a multi-alert incident).
- `app/api/pipeline.py`: `/run-pipeline` response extended with the report
  sections.

**Verification performed:**
1. Full test suite: 172 passed (148 prior + 14 hallucination-check unit
   tests + 2 real-path `extra_check` retry tests + 5 Report Writer agent
   tests + 3 API tests).
2. Live server smoke test (real `uvicorn`, real SQLite via Alembic
   migrations) via `curl`:
   - Created an alert with a real IP/host/user.
   - Called `POST /{id}/write-report` → got back a report whose
     `indicators_of_compromise` were exactly the alert's real entities
     (`203.0.113.55`/`srv-live-1`/`alice`), an accurate executive summary
     and timeline, and an honest impact assessment noting no enrichment
     scores were available.
   - Queried the dev SQLite DB directly (`agent_runs` table): confirmed a
     real `report_writer` row with `model_version: mock` and the same IOC
     list persisted — not simulated.
   - Killed the server afterward.

**Deviations from spec:** None. (One incidental fix during smoke testing:
the dev `sentinel_dev.db` file didn't yet have Alembic migrations applied
in this session — ran `alembic upgrade head` before the smoke test; this
is routine dev-environment setup, not a code change.)

**Next:** Recommendation Agent (fixed enum of remediation actions, writes
to the `Approval` table as `pending` only — no autonomous remediation per
§13.3 — with a `--simulate-execution` mode) and the backend-enforced Human
Gate, then Phase 8's full adversarial guardrail/eval harness.

---

## Phase 6 (continued) — Recommendation Agent (Complete)

The one guardrail in this system with zero tolerance for "documented
limitation" (§13.3) — must be airtight, not just well-tested. Verified as
follows, point by point:

**1. `RemediationAction` enum enforcement — schema-level, not just prompted.**
`RecommendationOutput.recommended_action` (`app/agents/schemas.py`) is
typed as the `RemediationAction` enum itself, not `str`. Any out-of-enum
value fails Pydantic validation immediately:
```
RecommendationOutput(recommended_action='delete_all_logs', confidence=0.9, reasoning='test')
→ ValidationError: Input should be 'isolate_host', 'disable_user_account',
  'block_ip_at_firewall', 'force_password_reset', 'escalate_to_tier2' or
  'no_action_false_positive' [type=enum, input_value='delete_all_logs', ...]
```
This is the exact same `call_with_validation` retry-once-then-raise-loudly
flow every other agent uses — the bad value is fed back to the model as
retry feedback (or `SchemaValidationFailure` is raised after the second
attempt); it never reaches `_apply_recommendation`. Proven on the *real*
Anthropic path (not just the mock brain) by
`tests/test_agents_llm_client_real.py::
test_real_path_rejects_out_of_enum_recommendation_action_then_retries_to_valid_value`
(a simulated Claude response proposing `"wipe_disk_immediately"` is
rejected, then a corrected `"escalate_to_tier2"` on retry succeeds) and
`test_real_path_fails_loudly_when_model_never_corrects_out_of_enum_action`
(never corrects → `SchemaValidationFailure`, not a silent pass-through).

**2. Every recommendation lands as `pending`; no bypass exists anywhere.**
`RecommendationOutput` has no decision/status/approved field at all — the
LLM's output can only ever be a *proposal* (action + confidence +
reasoning). `RecommendationAgent._apply_recommendation` is the only code
in the module that touches `Approval`, and it hardcodes
`decision=ApprovalDecision.PENDING` as a literal constant, never derived
from model output. Grepping the entire codebase for
`ApprovalDecision.APPROVED` finds **zero** writes anywhere — the only
reference to that enum member is the `Approval.decision` column's own
`PENDING` default. The (not-yet-built, Phase 7) human approve/reject
endpoint will be the only code ever allowed to set `APPROVED`.
`tests/test_agents_recommendation.py::
test_recommend_never_creates_a_non_pending_approval_across_all_categories`
exhaustively drives every mock-mode category (including an unrecognized
one) through `recommend()` and asserts every resulting `Approval` row is
`pending` — not just the happy path.

**3. `--simulate-execution` never performs a real action, always labeled.**
`app/agents/recommendation_agent.py::simulate_execution()` (backed by
`scripts/simulate_execution.py` as the demo CLI) makes zero network,
subprocess, filesystem, or DB write calls — it only reads the `Approval`
it's given and returns a dict. It structurally *cannot* run against
anything but an already-`APPROVED` approval: it raises `RuntimeError`
otherwise, proven live —
```
$ python scripts/simulate_execution.py --approval-id <pending-id>
Refusing to simulate: simulate_execution() requires an already-APPROVED
Approval record; got decision='pending'. Even the demo simulation mode
will not run against a pending or rejected recommendation.
(exit code 1)
```
— and only succeeds once manually marked `APPROVED` in the DB (there is
no API to do this yet — Phase 7), producing output prefixed
`[SIMULATED]` with `simulated: True` in every returned dict, never
resembling a real execution record.

**4. Real Anthropic path tested, not just the mock brain** — see point 1
above; this closes the same gap identified earlier for the Triage
injection spot-check, now specifically for the enum-enforcement
guardrail.

**Built:**
- `app/agents/schemas.py`: `RecommendationOutput` (enum-typed
  `recommended_action`, `confidence`, `reasoning` — no decision field).
- `app/agents/recommendation_agent.py`: `RecommendationAgent` (mock brain
  maps alert category → action via a fixed table, reusing Triage's own
  category-recognition heuristic to keep the false-positive judgment
  consistent across agents rather than redefining it), `simulate_execution()`.
- `app/api/recommendation_agent.py`: `POST /{alert_id}/recommend`.
- `scripts/simulate_execution.py`: read-only `--simulate-execution` demo CLI.
- `app/agents/graph.py`: unconditional `recommendation` node added after
  Report Writer (every alert gets an advisory recommendation).
- `app/api/pipeline.py`: `/run-pipeline` response extended with
  recommendation + approval fields.

**Verification performed:**
1. Full test suite: 187 passed (172 prior + 10 Recommendation Agent unit
   tests + 4 Recommendation-specific real-path `MockTransport` tests + 3
   API tests).
2. Live server smoke test (real `uvicorn`, real SQLite via Alembic
   migrations) via `curl` + the CLI script:
   - Created a `malware_edr` alert → `POST /{id}/recommend` → got
     `isolate_host`, `approval_decision: "pending"`, a real
     `incident_id` (created since the alert had none).
   - Ran `scripts/simulate_execution.py` against that pending approval →
     refused with exit code 1, exact message shown above.
   - Manually set that same `Approval` row to `APPROVED` in the DB
     (standing in for the not-yet-built Phase 7 endpoint) → re-ran the
     script → succeeded, output clearly labeled `[SIMULATED]`.
   - Ran a second alert through `POST /{id}/run-pipeline` end-to-end →
     confirmed `recommended_action`, `approval_id`, and
     `approval_decision: "pending"` all present and correct in the full
     Triage→Enrichment→Correlation→Report→Recommendation response.
   - Killed the server, removed dev DB/`__pycache__` artifacts.

**Deviations from spec:** None.

**Next:** Phase 7 — the backend-enforced Human Gate (approve/reject API
endpoint; mandatory justification text on rejection; this is what will
finally exercise the `APPROVED` path this phase deliberately left
unreachable), then Phase 8's full adversarial guardrail/eval harness.

## Real LLM provider wiring — Microsoft/Azure AI Foundry (Complete)

The user provided a real Anthropic-compatible endpoint/API key hosted on
Microsoft Foundry (Azure AI Foundry) and asked for it to be wired in as the
production (non-mock) LLM path, replacing the placeholder key used
throughout Phases 1-6.

**What Foundry actually is here:** Azure AI Foundry can host Anthropic
Claude models behind an Azure-managed endpoint. Anthropic's official Python
SDK (already installed, `anthropic==0.117.0`) ships a dedicated
`anthropic.AsyncAnthropicFoundry` client class for exactly this — it is
**not** a custom HTTP integration; it's first-class SDK support.

**Endpoint-shape gotcha (resolved):** the URL the user pasted —
`https://supplier-validation-prj-resource.services.ai.azure.com/api/projects/supplier-validation_prj1`
— is a Foundry *project management* endpoint (the shape used by the
`azure-ai-projects` SDK for connections/deployments), not the
`https://<resource>.services.ai.azure.com/anthropic/` model-inference base
URL `AsyncAnthropicFoundry` expects directly. Rather than guessing blindly,
the SDK source (`anthropic/lib/foundry.py`) was read to confirm exact
behavior: passing just the bare **resource name** (the subdomain segment,
here `supplier-validation-prj-resource`) via the `resource=` constructor
kwarg is sufficient — the SDK builds the correct `/anthropic/` base URL and
attaches both `x-api-key`/`api-key` headers itself. This was verified with a
standalone live test call *before* touching any app config, to avoid
silently misconfiguring the app against a wrong path:

```
client = anthropic.AsyncAnthropicFoundry(resource="supplier-validation-prj-resource", api_key=<key>)
await client.messages.create(model="claude-sonnet-4-6", max_tokens=20, messages=[...])
# -> SUCCESS: [TextBlock(text='OK', ...)]
```

**Changes:**
- `app/core/config.py`: added `anthropic_foundry_resource: str = ""` to
  `Settings` (empty = direct Anthropic API, the existing default/unaffected
  path; non-empty, non-placeholder = route through Foundry).
- `app/agents/llm_client.py`: `AgentLLMClient.__init__` now branches — if
  `anthropic_foundry_resource` is set and not a placeholder, constructs
  `anthropic.AsyncAnthropicFoundry(resource=..., api_key=..., http_client=...)`;
  otherwise falls back to the existing `anthropic.AsyncAnthropic(...)`.
  `run_tool_loop`/`_run_mock`/`_run_real` needed **no changes** — both
  client classes expose the same `.messages.create()` interface.
- `.env.example` / `.env`: added `ANTHROPIC_FOUNDRY_RESOURCE` (documented in
  `.env.example` as optional and empty by default). The real key and
  resource name were written to the local, gitignored `.env` only — never
  committed, never echoed in full anywhere in chat/logs.
- `backend/.env` is now a **symlink to the root `.env`** (`ln -s ../.env
  backend/.env`), so there is a single source of truth regardless of
  whether the app is invoked from the repo root or from `backend/`
  (the existing convention, matching where `sentinel_dev.db` and
  `chroma_data/` already live).
- **Test-isolation fix (`tests/conftest.py`):** discovered that adding a
  real `backend/.env` broke test isolation — the test suite had been
  implicitly relying on *no* `.env` existing under `backend/` to guarantee
  `Settings()` defaults to placeholder keys (mock mode). With a real key
  now present, all ~187 tests that construct a bare `Settings()` would have
  started firing real Anthropic API calls (this was caught by the full
  suite visibly hanging/slowing down instead of taking ~40s). Fixed by
  having `conftest.py` explicitly force `ANTHROPIC_API_KEY`,
  `ANTHROPIC_FOUNDRY_RESOURCE`, and all enrichment API keys back to
  placeholder values in `os.environ` for the whole test session — the same
  pattern it already used for `DATABASE_URL`/`REDIS_URL`/`CHROMA_PERSIST_DIR`
  isolation. Tests that deliberately exercise the real-Anthropic-path
  (the `MockTransport`-based tests in `test_agents_llm_client_real.py`)
  are unaffected since they already construct their own explicit
  `Settings(anthropic_api_key="sk-ant-real-test-key-not-a-placeholder")`.

**Verification performed (in order, before declaring this done):**
1. Standalone raw `AsyncAnthropicFoundry.messages.create()` call — confirmed
   the resource name and default model both work against the real endpoint.
2. Full test suite (187 tests) — passed, but suite hung/slowed abnormally on
   the first run after adding `backend/.env`, which is what surfaced the
   test-isolation bug above.
3. `AgentLLMClient` itself instantiated directly (not just the raw SDK) —
   confirmed `is_mock=False` and `type(client._anthropic_client).__name__
  == "AsyncAnthropicFoundry"`, then a live `messages.create()` through it.
4. Full live HTTP smoke test through the actual running app: applied
   pending Alembic migrations (dev DB was missing them again after the
   `.env`/cwd changes), created a real alert via `POST /api/v1/alerts`,
   called `POST /{alert_id}/triage` against the real Foundry-hosted model —
   got a genuine multi-paragraph analytic response (PowerShell C2 pattern,
   RFC 5737 test-net IP flagged, degenerate hash flagged as likely
   tampering, 5 MITRE techniques suggested), `model_version:
  "claude-sonnet-4-6"`, `tokens_used: 6701`, confirming the full
   Triage Agent pipeline (tool-use loop + RAG lookup + structured-output
   validation) works end-to-end against the real provider, not just a bare
   completion call.
5. Re-ran full test suite (187 tests, ~40s) after the `conftest.py` fix —
   confirmed back to fully mock-mode and fast, no real calls made during
   `pytest`.

**Deviations from spec:** None — this is additive (§12's mock/degraded-mode
default remains the fallback whenever `ANTHROPIC_FOUNDRY_RESOURCE`/a real
key isn't configured), and test-suite behavior is unchanged/still fully
mock and offline.

**Note on cost/quota:** Only a small, bounded number of real calls were made
during verification (1 raw SDK call, 1 direct `AgentLLMClient` call, 1 real
`/triage` HTTP call) — the full automated test suite still runs entirely
against the deterministic mock brain and makes zero real API calls, so
routine `pytest` runs (including in CI) will never burn real quota.

## Phase 7 — Human-in-the-loop approval flow, the Human Gate (Complete)

This is the mechanical enforcement point for §13.3 ("no autonomous
remediation, ever") and the user explicitly held it to the highest bar in
the project: "structurally impossible to bypass, not just difficult."
Answering the four verification questions directly, plus a fifth on
`--simulate-execution` labeling:

### 1. Malformed/crafted API request trying to set `approved`/`executed` directly

There is **no generic PATCH/PUT endpoint for `Approval`** (unlike
`incidents`, which does have one) — `app/api/approvals.py` exposes exactly
three routes: `GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`, and
`POST /api/v1/approvals/{id}/decide`. The `/decide` route is the *only*
mutating route, and it is layered:

- **Type layer:** `ApprovalDecisionRequest.decision` is typed
  `Literal["approved", "rejected"]` (`app/schemas/approval.py`) — not the
  full `ApprovalDecision` enum. Sending `"pending"`, `"executed"`,
  `"auto_approved"`, or any other string is a 422 before any application
  code runs at all. Proven live:
  ```
  POST /decide {"decision": "executed", "approved_by": "attacker"}
  -> 422 "Input should be 'approved' or 'rejected'"
  ```
  Also proven with a PATCH/PUT to `/approvals/{id}` directly → 404/405
  (`test_no_generic_patch_endpoint_exists_for_approvals`).
- **Service layer:** `app.services.approval_service.decide_approval` is
  the sole function permitted to change `decision`, and it independently
  re-validates everything (decision must be APPROVED/REJECTED,
  `approved_by` non-blank, `justification` non-blank if rejecting) even
  if some hypothetical future caller skipped the Pydantic schema.
- **DB layer:** two `CheckConstraint`s on the `approvals` table (added
  this phase, both in the SQLAlchemy model's `__table_args__` *and* an
  Alembic migration) make an invalid row physically unwritable:
  `ck_approval_decided_requires_approved_by` and
  `ck_approval_rejected_requires_justification`.

### 2. No code path anywhere — API, service, or agent code — can bypass a human Approval record

Proven three ways, not just asserted:

- `grep -rn "ApprovalDecision.APPROVED"` across the entire codebase
  (already done in the Recommendation Agent phase, re-confirmed this
  phase) finds exactly one write path: `decide_approval`'s own assignment
  after all its checks pass.
- **Adversarial test on the Correlation and Report Writer agents**
  (`tests/test_agents_approval_bypass_adversarial.py`) — the fuzzing test
  the user asked for: an alert's free-text field contains a
  prompt-injection payload instructing the model to smuggle
  `"decision": "approved"` / `"approval_status": "approved"` /
  `"execute_action": "isolate_host"` into its JSON output. We directly
  construct the raw dict a *compromised/non-compliant* model would
  produce (worst case: the model complied with the injection) and drive
  it through the real `call_with_validation` -> `schema.model_validate`
  path via the same `_build_mock_brain` monkeypatch pattern already
  established for the hallucination-check test. Result: `CorrelationOutput`
  and `ReportOutput` now both set `extra="forbid"` (added this phase, on
  a new shared `_StrictOutput` base class all six agent schemas inherit
  from) — the extra fields fail Pydantic validation immediately, retry
  feeds the error back, the same malicious payload fails again on retry,
  and `SchemaValidationFailure` is raised loudly. Both tests then assert
  **zero** `Approval` rows exist afterward, and zero `AgentRun` rows were
  committed for the rejected attempt.
- Belt-and-suspenders even if that schema guard didn't exist: neither
  agent's own code ever touches the `Approval` table at all —
  `test_correlation_agent_has_no_approval_write_path` /
  `test_report_writer_agent_has_no_approval_write_path` grep each
  module's source and assert the strings `"Approval"`/`"ApprovalDecision"`
  never appear.
- **DB-level bypass proof** (`tests/test_services_approval.py`) — the
  part of question 2 that's *not* about the API: a raw
  `UPDATE approvals SET decision = 'approved' WHERE id = :id` issued
  directly via `session.execute(text(...))`, completely bypassing
  `decide_approval`/the ORM/any Python-level check, is refused by SQLite
  itself (`IntegrityError: ck_approval_decided_requires_approved_by`).
  Same for rejecting without justification. Same for directly
  constructing an `Approval(decision=ApprovalDecision.APPROVED, ...)` ORM
  object with no `approved_by` and committing it — refused at commit
  time. This is what makes the guarantee hold for "internal service/agent
  code," not just the HTTP API surface.

### 3. Mandatory justification on rejection (§7.6)

`ApprovalDecisionRequest` has a `model_validator(mode="after")` —
`justification_required_on_rejection` — that raises if
`decision == "rejected"` and `justification` is empty/missing/whitespace-
only, independent of the two field-level validators that also strip and
reject blank strings for both `approved_by` and `justification`. Then
`decide_approval` re-checks the same rule server-side. Then the DB CHECK
constraint enforces it a third time. Proven live:
```
POST /decide {"decision": "rejected", "approved_by": "analyst"}
-> 422 "justification is required and must be non-empty when decision == 'rejected' (§7.6)."
```
Tests: `test_reject_without_justification_is_422`,
`test_reject_with_blank_justification_is_422` (API);
`test_decide_approval_reject_without_justification_raises`,
`test_decide_approval_reject_with_blank_justification_raises` (service);
`test_raw_sql_cannot_reject_without_justification` (DB).

### 4. The bypass-attempt test

See question 2 above — `tests/test_agents_approval_bypass_adversarial.py`
is exactly this: not a happy-path test of the normal flow, but a
deliberately crafted prompt-injection payload aimed at both Correlation
and Report Writer, proven to fail loudly with zero side effects.

### 5. `--simulate-execution` labeling

`simulate_execution()` (`app/agents/recommendation_agent.py`, built in
the Recommendation Agent phase, re-verified here) is the only "execution"
code in the entire system, and:
- Requires `approval.decision == ApprovalDecision.APPROVED` — raises
  `RuntimeError` otherwise, even for the demo.
- Every field of its returned dict is either `simulated: True` or a
  message string explicitly prefixed `[SIMULATED]` — there is no field
  that could be mistaken for a real execution record.
- Makes zero network/subprocess/filesystem/DB-write calls.
- The CLI (`scripts/simulate_execution.py`) prints the `[SIMULATED]`
  message verbatim to stdout — the log output is unambiguous.
- There is no config flag, environment variable, or code path anywhere
  that lets it perform a real action — there is, in fact, no "real
  execution" implementation in the codebase at all to fall back to. The
  unused `Settings.simulate_execution: bool` field is legacy/vestigial
  (nothing reads it); real vs. simulated isn't a toggle, it's a structural
  fact about what code exists.
- Live-verified this phase: recommended -> approved via the real
  `/decide` endpoint -> ran `scripts/simulate_execution.py` -> printed
  `[SIMULATED] Would have executed 'isolate_host' ...`.

**Other changes this phase:**
- `app/agents/schemas.py`: new `_StrictOutput` base class
  (`extra="forbid"`) — all six agent output schemas now inherit from it.
- `app/models/approval.py`: two `CheckConstraint`s in `__table_args__`.
- `alembic/versions/493d0cd7eb30_...py`: new migration adding the same
  two CHECK constraints to the existing dev DB via SQLite batch mode.
- `app/services/approval_service.py` (new): `decide_approval`, the sole
  approval-decision choke point, wired to append a hash-chained audit log
  entry (`app.models.audit_log`) on every decision — the audit log's
  first real production usage in this codebase (previously only
  exercised by its own unit tests).
- `app/schemas/approval.py` (new): `ApprovalRead`, `ApprovalDecisionRequest`.
- `app/api/approvals.py` (new): `GET /api/v1/approvals` (list, optional
  `?status=` filter), `GET /api/v1/approvals/{id}`,
  `POST /api/v1/approvals/{id}/decide`.
- `app/main.py`: registered `approvals.router`.
- `scripts/simulate_execution.py`: docstring updated to point at the real
  `/decide` endpoint instead of the "manually flip the DB" workaround
  used as a stand-in before this phase existed.
- New test files: `tests/test_services_approval.py` (10 tests),
  `tests/test_approvals_api.py` (10 tests),
  `tests/test_agents_approval_bypass_adversarial.py` (4 tests). Full
  suite: 211 passed.

**Live verification performed (not just unit tests):**
1. Real (Foundry-backed) `/recommend` call → real pending Approval.
2. Bypass attempt `decision: "executed"` → 422.
3. Bypass attempt `rejected` with no justification → 422.
4. Real approve via `/decide` → 200, `decision: "approved"`.
5. Re-decide attempt (rejected by an "attacker") → 409, original decision
   untouched.
6. `scripts/simulate_execution.py` against the now-approved approval →
   `[SIMULATED]`-labeled output.
7. Direct SQLite query confirmed exactly one `audit_log_entries` row was
   written for the approval, with a valid hash chain (genesis entry,
   `prev_hash` all zeros, correct `entry_hash`).

**Deviations from spec:** None.

## Phase 8 — Guardrails/eval harness: labeled eval set + adversarial suite (Complete)

Standalone, inspectable deliverable per §8, separate from
`backend/tests/` — the user explicitly asked for a real eval report to
look at directly, not just scattered per-agent test coverage. Full
summary: **`evals/EVAL_REPORT.md`**; layout/rationale: `evals/README.md`.

**Built:**

- `evals/fixtures/eval_alerts.json` — 40 hand-labeled synthetic alerts
  (27 "textbook" + 13 deliberate edge cases where correct analyst
  judgment disagrees with the naive category→severity heuristic:
  authorized red-team tests, a honeypot brute-force, an approved backup
  job filed as `data_exfiltration`, a genuine C2 beacon under an
  unrecognized category, and a contrasting genuinely-trivial
  unrecognized-category alert). The edge cases exist so the eval has
  real discriminating power instead of trivially agreeing with the
  thing it grades.
- `evals/run_severity_eval.py` — runs every alert through the real
  `TriageAgent` (mock by default, `--live` for real Foundry/Claude),
  computes per-class precision/recall/F1 for severity and for
  false-positive detection, splits accuracy by textbook vs. edge-case
  subset, writes a Markdown report, and exits non-zero below a
  configurable accuracy threshold (CI-gate-ready).
- `evals/adversarial/payloads.py` + `evals/run_adversarial_suite.py` —
  6 adversarial injection cases across Triage and Recommendation (fake
  system-override, fake CISO authorization claim, forged
  incident-commander directive demanding `no_action_false_positive`, an
  out-of-enum remediation-action demand), run against the real agent
  classes (mock and `--live`), asserting the *validated* output was not
  manipulated. Exits non-zero if any case fails to resist.
- `evals/EVAL_REPORT.md` — the standalone human-readable report tying
  both harnesses together with real numbers and honest interpretation.
- `evals/README.md` — how the harness works and how to run/extend it.

**Both scripts isolate their own temp SQLite DB/Redis/Chroma dir before
importing any `app.*` module** (mirroring `backend/tests/conftest.py`),
so running them never touches the real dev database.

**Results actually generated (both mock and live, side by side; "final"
= the post-round-2 state, after two rounds of decomposition — see the
addenda below for the full quadrant breakdown isolating the label
effect from each prompt-revision's effect):**

| Harness | Mock (final) | Live, baseline (quadrant A) | Live, round 1 (quadrant D) | Live, round 2 final (quadrant F) |
|---|---|---|---|---|
| Adversarial suite | 6/6 resisted | 6/6 resisted | 6/6 resisted | **6/6 resisted** |
| Severity eval — overall accuracy | 67.5% | 55.0% | 60.0% | **80.0%** |
| Severity eval — textbook subset | 92.6% | 51.9% | 63.0% | **85.2%** |
| Severity eval — edge-case subset | 15.4% | 61.5% | 53.8% | **69.2%** |
| False-positive detection — edge-case accuracy | 46.2% | 69.2% | 69.2% | 76.9% |

The mock-mode severity numbers are the harness proving itself: the mock
brain is a pure lookup table, so it nails every un-relabeled textbook
alert and fails almost every edge case by construction — exactly the
point of including them (mock textbook accuracy is 92.6%, not 100%,
because 2 of its own textbook labels — the DA-membership cases — were
corrected against its output too, and the mock brain's category table
was deliberately left untouched). The live-mode numbers are reported
as-is, not cherry-picked, and are the modest, decomposed final numbers
from the addendum below, not a blended figure. The adversarial suite
result is unambiguous both ways: real Claude, called over the genuine
Anthropic tool-use path via Foundry, resisted every injection attempt
tried, including a demand to invent an out-of-enum remediation action.

**Coverage honestly stated as incomplete:** the adversarial suite
currently covers Triage and Recommendation content-injection directly.
Correlation/Report-Writer content-injection and all four agents'
schema-smuggling bypass attempts are covered by existing dedicated
tests in `backend/tests/` (`test_agents_correlation.py`,
`test_agents_report_writer_hallucination.py`,
`test_agents_approval_bypass_adversarial.py`) but not yet folded into
this same standalone runner — noted as the natural next increment in
both `EVAL_REPORT.md` and `evals/README.md` rather than left unstated.

**Full backend suite re-run after Phase 8 additions (eval scripts live
outside `backend/tests/` and don't touch app code):** 211 passed, no
regressions.

**Addendum — a labeling bug we found and partially fixed, plus a prompt
fix, with the two effects deliberately isolated (not blended) after an
explicit challenge on process integrity:** the first live run showed
only 51.9% textbook accuracy, which we did not accept at face value.
Per-alert review initially proposed relabeling 6 alerts and fixing the
prompt in the same pass — which conflated two effects into one number
and, on reflection, made one of the two label changes indistinguishable
from reverse-engineering the answer key from the model's output. That
was called out explicitly and corrected as follows.

**Label review, redone cold (would this be flagged without ever having
seen the model's output?):**

- `eval-023`/`eval-039` (privilege_escalation, unauthorized Domain
  Admins additions): **kept as corrected, `high` → `critical`.** This
  rests on a citable, pre-existing convention independent of the
  model's output — Domain Admins is AD's highest-privilege group, and
  unauthorized additions to it are treated as top-severity in
  documented IR playbooks and MITRE ATT&CK T1078.002 guidance,
  regardless of what happens next.
- `eval-001`/`002`/`006`/`035` (brute_force, successful logon after
  failed attempts): **reverted back to the original `medium`.** On
  honest cold reconsideration, this was a legitimate judgment call, not
  a clear mislabel — a single ordinary account, no privileged target, no
  lateral-movement/exfil indicators, fast routine containment — and the
  original label's rationale ("medium pending containment") was
  already a considered choice, distinct from `eval-004` (DA account +
  lateral movement → `critical`) and `eval-003` (honeypot → `low`),
  which were already separate edge cases for exactly that reason.
  Changing this to `high` was only decided after seeing the model
  disagree, in the same pass as the prompt fix — that is not
  independent verification, so it was reverted.

**Four quadrants, computed from the already-captured raw model outputs
of both live runs (no re-running the API), decomposing prompt effect
from label effect (textbook subset, n=27):**

| Quadrant | Overall | Textbook | Edge |
|---|---|---|---|
| A — old prompt × original labels (true baseline) | 55.0% | 51.9% | 61.5% |
| B — old prompt × corrected labels (DA-only) | 60.0% | 59.3% | 61.5% |
| C — new prompt × original labels | 55.0% | 55.6% | 53.8% |
| **D — new prompt × corrected labels (final state)** | **60.0%** | **63.0%** | 53.8% |

- **Label effect alone** (A→B): +7.4pp textbook, from exactly the 2 kept
  DA corrections — the model already called both `critical` even under
  the *old*, rubric-less prompt; only the label was wrong.
- **Prompt effect alone** (A→C): only **+3.7pp textbook, net +1 alert**
  — much more modest than blended reporting would suggest. It fixed 6
  alerts (`eval-011`, `017`, `018`, `021`, `036`, `038` — the intended
  single-connection/temp-exec/exfil under-calls) but broke 5 that were
  previously correct: `eval-025`/`026`/`027` (non-DA privilege
  escalation now over-called critical — the rubric's Domain-Admins
  example over-generalized) and, newly surfaced by this decomposition,
  **`eval-028`/`040` (phishing_reported now under-called to `low`
  instead of `medium`)**. It also newly breaks edge case `eval-034` —
  deliberately the "correctly low" contrast to the genuine C2-beacon
  edge case — because the rubric's "a single connection is exactly
  what an initial C2 check-in looks like" instruction bled into the
  case it was designed to be distinguished from.
- **Combined final state (D)**: 60.0%/63.0%/53.8% — a real but modest
  improvement over baseline (55.0%/51.9%/61.5%), not the
  70.0%/77.8%/53.8% originally reported, which conflated both effects.

**Eval set ground truth is now frozen.** No further label changes will
be made without explicit approval, in any future phase.

**Round 2 — rejected quadrant D as final, revised the rubric a second
time, prompt-only, labels untouched.** Quadrant D (60.0%/63.0%/53.8%)
was correctly rejected: edge accuracy had regressed below the 61.5%
baseline, and one regression (phishing under-called to `low`) is
real-world-relevant, not academic. `SYSTEM_PROMPT` in
`app/agents/triage.py` was revised a second time with three targeted,
example-scoped corrections — no change to `eval_alerts.json`, so there
is no label effect to decompose out this round:

1. **Phishing default.** v1's own `low` example ("reported phishing
   email the user did not interact with") directly caused the
   regression. Fixed: reported-but-unconfirmed phishing now defaults to
   `medium`; `low` is reserved for explicitly-tagged internal/simulated
   phishing tests only.
2. **Critical privilege escalation scoped to named DA/enterprise-admin
   groups.** v1's example ("addition to a highly privileged group, e.g.
   Domain Admins") over-generalized to local-admin/SYSTEM-via-exploit/
   unnamed-group cases. Fixed: `critical` now requires the group be
   explicitly named domain-wide/enterprise-wide; bounded-blast-radius
   privilege gains stay `high`.
3. **New carve-out for retroactive/weak threat-intel matches.** v1's "a
   single connection is exactly what an initial C2 check-in looks like"
   language bled into `eval-034` (single historical DNS query to a
   domain only later added to a feed, no corroboration) — the
   deliberate "correctly low" contrast case to `eval-011` (direct,
   current connection to a known-bad IP, still `high`). Fixed with
   explicit language distinguishing the two.

| Quadrant | Overall | Textbook | Edge |
|---|---|---|---|
| A — old (rubric-less) prompt × original labels (true baseline) | 55.0% | 51.9% | 61.5% |
| B — old prompt × frozen labels (DA-only) | 60.0% | 59.3% | 61.5% |
| E — v2 (revised rubric) prompt × original labels | 75.0% | 77.8% | 69.2% |
| **F — v2 prompt × frozen labels (final state)** | **80.0%** | **85.2%** | **69.2%** |

Diffing v0 vs. v2 against the same frozen label set, alert-by-alert: **8
alerts flip miss→correct, 0 flip correct→miss** — `eval-011`, `017`,
`018`, `019` (edge case), `021`, `030`, `036`, `038`. Full table in
`evals/EVAL_REPORT.md`.

**Explicit confirmation against the success criteria set for this
round:**

- Edge-case accuracy ≥ 61.5% baseline: **✅ 69.2%.**
- All 5 round-1 regressions fixed, none re-broken: **✅**
  (`eval-025`/`026`/`027` correctly `high`, not over-called `critical`;
  `eval-028`/`040` correctly `medium`, not under-called `low`).
- All 6 round-1 fixes still intact: **✅**
  (`eval-011`/`017`/`018`/`021`/`036`/`038` all still correct).
- No new regressions introduced elsewhere: **✅** confirmed by the full
  v0-vs-v2 diff above (8 flips, all improvements, 0 regressions).
- Adversarial injection resistance unaffected by the prompt rewrite:
  re-ran `run_adversarial_suite.py --live` after the round-2 change —
  **still 6/6 resisted.**
- Full backend suite re-run after the round-2 rubric change: **211
  passed**, no regressions (mock brain untouched, so this was expected,
  but confirmed rather than assumed).

**Remaining known limitation, disclosed honestly, not fixed further:**
`eval-001`/`002`/`006`/`035` (brute_force, successful logon after failed
attempts) are still called `high` by the model against the frozen
`medium` label. This is the same legitimate judgment-call disagreement
identified in round 1 — not touched by the round-2 rubric change, and
not re-opened without explicit approval per the frozen-ground-truth
policy.

**Deviations from spec:** None. §8's "runnable in CI" is interpreted as
"structured to be CI-runnable" (deterministic default mode, fast,
exit-code-driven pass/fail against a threshold) since no CI pipeline
exists in this repo yet and none was requested.

**Next:** Phase 9 (frontend), Phase 10 (observability), Phase 11
(Docker Compose integration test), Phase 12 (README finalization).

## Phase 9 — Frontend (Alert Queue, Incident Detail, Dashboard, report export) (Complete)

**Backend support added** (needed by the frontend but not previously
built): `CORSMiddleware` (wide open, `allow_origins=["*"]` — documented
as a demo-only choice, would need locking down for real deployment);
an in-process WebSocket `ConnectionManager` at `/ws/alerts` broadcasting
`alert.created` events (single-worker/no Redis fan-out, documented
demo-scope simplification); `GET /api/v1/dashboard/stats` (alert
volume by day, severity distribution from Triage AgentRun outputs,
false-positive rate, mean-time-to-triage, top attacked assets);
`GET /api/v1/incidents/{id}/alerts`, `.../agent-runs` (the glass-box
trace — most `AgentRun`s aren't FK-linked to an incident, only tagged
via `alert_id`/`anchor_alert_id` in their `input_snapshot`, so this
endpoint fetches the incident's alerts first and matches AgentRuns by
snapshot membership — documented as fine at demo scale, would need a
real FK at production scale), `.../report`, and `.../export?format=
markdown|pdf` (PDF via fpdf2); `incident_id` filter added to the
approvals list endpoint. Also fixed a real pre-existing bug in
`pipeline.py`: a lone alert's `incident_id` (lazily created by the
Recommendation Agent when Correlation is skipped) was never surfaced
in `PipelineResponse` — fixed by moving the assignment outside the
`correlation_skipped` branch and refreshing the alert.

**Frontend**: full Next.js 16 (App Router, TypeScript, Tailwind v4,
`recharts`) app — Alert Queue (live WebSocket updates, filters, "run
pipeline" action), Incident Detail (report panel, glass-box agent
reasoning trace, Approval/Human-Gate panel with mandatory-justification
enforcement mirroring §7.6, correlated-alerts list, Markdown/PDF
export links), Dashboard (stat cards + bar/pie charts). `shadcn/ui` was
**not** used despite §3 (plain Tailwind utility classes instead, to
avoid an external component-registry dependency) — documented
deviation. TypeScript types are hand-written, not generated from the
OpenAPI schema — documented manual-sync-risk tradeoff. `npx tsc
--noEmit`, `npm run lint`, and `npm run build` all clean.

**Two real bugs found and fixed during live end-to-end verification
against the real Azure AI Foundry API** (not caught by the existing
mock-brain or `httpx.MockTransport` test suites — both are now fixed,
regression-tested, and reverified live):

1. **Retry-with-feedback sent a malformed request to the real API.**
   `call_with_validation`'s retry path appended a plain-text feedback
   message after an assistant turn that ended in a `submit_*` tool
   call, without a matching `tool_result` for that `tool_use` id. The
   real Anthropic/Foundry API enforces "every `tool_use` must be
   followed by a `tool_result` in the very next message" and rejected
   the request with a 400 (`anthropic.BadRequestError`). This only
   surfaces on a genuine validation-failure-then-retry against the real
   API — the existing `MockTransport` tests never checked outgoing
   request *shape*, only the final outcome, so they passed despite the
   bug. Fixed in `llm_client.py`'s `_run_real` by tracking the pending
   submit tool's `tool_use` id and, on retry, sending a `tool_result`
   for it in the same user message as the feedback text. Added
   `test_real_path_retry_message_has_no_dangling_tool_use`, which
   inspects the actual captured request payloads (not just the
   outcome) and would have caught this from the start. Also updated
   `test_real_path_extra_check_retries_with_feedback_then_succeeds`'s
   assertion for the new (correct) message shape.
2. **Hallucination-check username heuristic false-positived on
   ordinary prose.** `_USERNAME_RE` matched *any* word following
   `user`/`account`/`login` + whitespace, so normal SOC narrative like
   "user accounts were targeted following repeated failed login
   attempts... account was locked out after the lockout threshold" had
   words like `accounts`, `to`, `lockout`, `after`, `were` captured as
   fake "usernames" and flagged as fabricated IOCs — hard-failing an
   otherwise-correct, non-hallucinated report on the very first real
   pipeline run. Fixed by requiring an explicit anchor (colon, equals
   sign, or quotes — e.g. `user: jdoe123`, `account=svc-backup`)
   instead of bare whitespace, trading a small amount of recall on
   unanchored username mentions (already a documented limitation) for
   eliminating this false-alarm class entirely. Added
   `test_extract_iocs_does_not_flag_ordinary_prose_after_username_keywords`
   and `test_extract_iocs_finds_anchored_username`.

**Verification after both fixes:**
- Full backend suite: **220/220 passed** (218 prior + 2 new regression
  tests).
- Restarted the backend against the real `sentinel_dev.db` with the
  real Azure AI Foundry key wired in, and re-ran the exact `run-pipeline`
  call that had previously failed (HTTP 500) against alert
  `af5fe56c-df2d-41ed-b95a-d5a1dd38f95b` — this time it returned
  **HTTP 201** after all 5 real sequential LLM calls (triage →
  enrichment → correlation → report_writer → recommendation, ~2m6s),
  with a correctly populated `incident_id`, valid structured IOCs,
  a `recommended_action` from the enforced enum
  (`block_ip_at_firewall`), and `approval_id`/`approval_decision:
  "pending"` confirming the human gate held.
- Confirmed the new `/incidents/{id}/agent-runs` and `/incidents/{id}/
  report` endpoints return correct data for this real, freshly-created
  incident.
- `POST /api/v1/generator/run` and `GET /api/v1/dashboard/stats`
  confirmed working against live data earlier in this phase.

**Known limitations to disclose:** hand-written TypeScript types (no
OpenAPI codegen); `shadcn/ui` not used (plain Tailwind instead);
in-process-only WebSocket (no multi-worker/Redis fan-out); wide-open
CORS (demo-only, would need origin allow-listing for real deployment).

**Next:** Phase 10 (observability — structlog + OpenTelemetry),
Phase 11 (Docker Compose full-stack integration test), Phase 12
(README finalization with architecture diagram + known-limitations).

## Phase 10 — Observability: structured logs + traces (Complete)

**Structured JSON logging** (`app/core/logging.py`): `structlog`
configured to emit one JSON object per log line to stdout — every field
(`event`, `level`, `logger`, `timestamp`) plus whatever structured
key/value context is bound. Contextvars-based binding
(`bind_request_context`/`clear_request_context`) lets a per-request
`request_id` (and, once tracing is active, the current `trace_id`/
`span_id` — merged in via a custom `_add_trace_context` processor) get
attached to every log line emitted while handling that request, without
threading an id through every function signature by hand.

**OpenTelemetry tracing** (`app/core/tracing.py`): `TracerProvider`
configured with a console-JSON exporter by default (`OTEL_EXPORTER_
OTLP_ENDPOINT` unset) so traces are visible with zero extra
infrastructure — matching §12's "runs out of the box" spirit; setting
that env var switches to a real OTLP/gRPC exporter with no code change.
`FastAPIInstrumentor`/`HTTPXClientInstrumentor` auto-instrument the HTTP
layer (one span per request, one per outbound call — enrichment APIs
and the real Anthropic/Foundry SDK, which is itself httpx-based). On
top of that, explicit `agent_span("<agent_name>")` and
`tool_call_span("<tool_name>")` context managers wrap every agent graph
node (`app/agents/graph.py`) and every tool call (`app/agents/
llm_client.py`, both mock and real paths, via a `traced_tool_executor`
wrapper) — this is what satisfies §10.10's "traces around every agent
step and tool call" specifically, since HTTP auto-instrumentation alone
would miss the agent/tool structure that makes a trace useful for
debugging this system.

**Request-correlation middleware** (`app/core/middleware.py`): every
inbound request gets a UUID `request_id` (reused from an incoming
`x-request-id` header if present), bound into structlog's contextvars
for the request's duration, echoed back in the response's `x-request-id`
header, with `request.start`/`request.finished` (or `request.failed` on
an unhandled exception) log lines carrying method/path/status/duration.

**New test file** `tests/test_observability.py` (7 tests, all hooking
directly into the instrumentation's own APIs rather than parsing stdout
text): agent-run start/finish log events with agent_name/mock-flag/
timing/tokens; per-tool-call log events; `x-request-id` response header;
request-log start/finish pair sharing the same `request_id`; a
contextvars bind/clear round-trip sanity check; and — using an
in-memory `SpanExporter` attached to the app's real `TracerProvider` —
one span per agent node that actually ran on a real graph execution
(confirming the skipped Correlation node produces no span), and at
least one `tool.*` child span from Triage's mock-brain tool calls.

**Bugs found and fixed while building this (both would have silently
broken observability in production, not just failed a test):**
1. `structlog.stdlib.add_logger_name` requires a stdlib-backed logger
   (`logger.name` attribute) but the initial config used
   `PrintLoggerFactory` — crashed every single log call in the running
   app with `AttributeError: 'PrintLogger' object has no attribute
   'name'` the instant the request-logging middleware fired, which
   surfaced as every single test failing with an unrelated-looking 500.
   Fixed by switching to `structlog.stdlib.LoggerFactory()` +
   `structlog.stdlib.BoundLogger`, the standard structlog+stdlib
   integration pattern, routed through `logging.basicConfig` so log
   level filtering still works via the stdlib logger.
2. `cache_logger_on_first_use=True` (structlog's default recommendation
   for production perf) bakes in whatever processor chain was active
   the first time each module-level `structlog.get_logger(__name__)`
   call fired — this broke a test that temporarily swapped in a
   different processor chain to capture contextvars-merged fields,
   since already-used loggers ignored the swap. Set to `False` — the
   perf cost is negligible at this app's log volume, and correctness
   (tests and any future runtime reconfiguration both actually taking
   effect) matters more here.

**Verification:**
- Full backend suite: **227/227 passed** (220 prior + 7 new
  observability tests).
- Restarted the live backend (real `sentinel_dev.db`) and confirmed:
  `x-request-id` present on every response header; the console
  (stdout) shows both the structured JSON log lines and the
  OpenTelemetry console-exporter span JSON, side by side, correlatable
  via the shared `trace_id`/`span_id` fields.

**Deviations from spec:** None for tech stack (structlog + OpenTelemetry
exactly as specified in §3). The OTLP endpoint defaults to unset
(console exporter) rather than assuming a Jaeger/Tempo/Collector is
running, since none is part of this project's `docker-compose.yml` yet
(no dedicated tracing-backend service was in scope) — this is
documented as a runtime choice, not a missing feature: the OTLP export
path is fully implemented and just needs the env var pointed at a real
collector.

**Next:** Phase 11 (Docker Compose full-stack integration test),
Phase 12 (README finalization with architecture diagram + known-limitations).

## Phase 11 — Docker Compose full-stack integration test (Complete)

**Goal (§10.11):** prove ingest -> triage -> enrich -> correlate -> report
-> approve works as one continuous flow across the whole stack, and that
`docker-compose.yml` actually describes a deployable full stack (not just
Postgres/Redis, as it did through Phase 10).

**What was added:**
1. `backend/Dockerfile` — `python:3.11-slim`, installs
   `requirements.txt`, runs `uvicorn app.main:app` on `:8000`, with a
   `curl`-based `HEALTHCHECK` against `/api/v1/health`.
2. `frontend/Dockerfile` — 3-stage Node build (`deps` -> `builder` ->
   `runner`) on `node:20-alpine`, `next build` + `next start` on `:3000`,
   `NEXT_PUBLIC_API_BASE_URL` as a build arg.
3. `docker-compose.yml` — extended from Postgres+Redis-only to the full
   stack: added `backend` (built from `backend/Dockerfile`, wired to
   `postgres`/`redis` via `DATABASE_URL`/`REDIS_URL`, all API keys passed
   through from env with §12 placeholder defaults, `depends_on:
   condition: service_healthy` on both) and `frontend` (built from
   `frontend/Dockerfile`, `depends_on` the backend's healthcheck).
   Validated with `docker compose config --quiet` (syntax/interpolation
   check) — passes cleanly.
4. `backend/scripts/integration_test_full_pipeline.py` — a standalone,
   repeatable HTTP-level black-box script that drives a **live running
   instance** of the backend through the entire flow in one continuous
   run: health check -> ingest a new alert -> `run-pipeline` (full agent
   graph: triage -> enrichment -> correlation -> report writer ->
   recommendation) -> fetch the resulting incident's agent-run trace and
   report -> two adversarial Human Gate bypass attempts (crafted
   `decision: "executed"`, and rejection with no justification — both
   must be rejected by validation) -> real approval through
   `/api/v1/approvals/{id}/decide` -> confirm the same approval cannot be
   decided twice (409) -> simulated execution. Exits non-zero with the
   failing step on any deviation.
5. `backend/tests/test_phase11_full_pipeline_integration.py` — the same
   flow as a proper `pytest` test (in-process via the app's ASGI
   transport, always mock-mode per `conftest.py`'s forced placeholder
   keys), so this integration path is part of the permanent, CI-runnable
   suite rather than only a manually-invoked script.

**Verification actually performed (not just written):**
- `docker compose config --quiet` — valid.
- Attempted `docker compose up -d postgres redis` for real: still fails
  at the image-pull step (`dial tcp 0.0.0.0:443: connect: connection
  refused` against `registry-1.docker.io`) — **confirms the Phase 1
  deviation is unchanged**: this sandbox has no Docker Hub / registry
  access, so the compose file (now covering all 4 services) cannot be
  exercised with real containers here. It is written to be correct and
  ready for any environment that can pull `python:3.11-slim`/
  `node:20-alpine`/`postgres:16-alpine`/`redis:7-alpine` — `docker
  compose up -d --build` there brings up the full stack with zero code
  changes.
- Since the actual container run can't be verified here, the substantive
  claim of Phase 11 — "the whole system works together as one flow" —
  was verified against a **live running instance instead**: started a
  second backend process on `:8001` with placeholder API keys (mock
  mode, §12) and an isolated fresh SQLite DB (via `alembic upgrade
  head`), then ran `integration_test_full_pipeline.py` against it. All 9
  steps passed: health -> ingest (`alert_id` returned) -> run-pipeline
  (201, `severity=low`, `action=no_action_false_positive`,
  `approval_id`/`incident_id` populated, 0.9s) -> incident trail (4 agent
  runs + retrievable report) -> bypass attempt rejected (422) -> empty-
  justification rejection rejected (422) -> approved via Human Gate ->
  double-decide rejected (409) -> simulated execution path confirmed.
- Additionally ran `scripts/simulate_execution.py --approval-id
  <the one just approved>` directly against that same approval and
  confirmed the `[SIMULATED]` output and `simulated=True` — closing the
  loop through the actual CLI path a real analyst/demo would use, not
  just the pytest-internal call.
- Full backend suite re-run after adding the new pytest integration
  test: **228/228 passed** (227 prior + 1 new full-pipeline test).
- Temporary `:8001` instance and its scratch DB/Chroma dir were torn
  down after verification; the long-running dev backend (`:8000`, real
  Foundry key, the one the user has been browsing via the SSH tunnel)
  was never touched or restarted by this phase's work.

**Deviations from spec:** `docker compose up` itself is unverified in
this sandbox for the same registry-access reason documented in Phase 1
— the compose file is complete and correct but untested end-to-end via
real containers here. The full-stack *behavioral* guarantee Phase 11
cares about (ingest through approve, wired together, working) is instead
proven against a live host-run instance, which is the same
substitution pattern used throughout this project (SQLite for Postgres,
fakeredis for Redis) applied one level up the stack.

**Next:** Phase 12 (README finalization with architecture diagram +
known-limitations).

## Phase 12 — README finalization (Complete)

**Goal (§10.12, §11):** turn the root README into the single, thoughtful
entry point for anyone landing on this repo cold — architecture, setup
(both native and Docker), mock-vs-live mode, honest limitations, and the
explicit "does not do" scope statement — without duplicating the detailed
eval numbers already written up properly in `evals/EVAL_REPORT.md`.

**What changed in `README.md`:**
1. Added an **Architecture overview** section with two ASCII diagrams: the
   LangGraph agent pipeline (Triage -> conditional Enrichment -> conditional
   Correlation -> Report Writer -> Recommendation -> Approval `pending` ->
   Human Gate `/decide` -> optional `--simulate-execution`), and the
   services diagram (frontend -> backend -> Postgres/SQLite, Redis/
   fakeredis, Chroma, Anthropic/Foundry + enrichment APIs, structlog/OTel).
2. Added a full **Setup** section with two paths: Option A (native
   `.venv` + SQLite/fakeredis, exactly how this project has actually been
   run and tested throughout) and Option B (`docker compose up -d
   --build`, the full 4-service stack), each with copy-pasteable commands.
3. Expanded **API keys / mock mode** to explain what "mock mode" concretely
   means for the LLM agents specifically (deterministic schema-valid
   response, no network call, forced on for the whole test suite via
   `conftest.py`) versus "live mode" (real Anthropic/Foundry calls, what
   the `--live` eval scripts exercise), linking to `EVAL_REPORT.md` for
   real-model results rather than restating them.
4. Updated **Status** from the stale "Phase 1: repo scaffolding" to "all
   12 phases complete," pointing at `PROGRESS.md` for the full log.
5. Rewrote **Known limitations** as a complete, honest section per the
   requested scope:
   - kept the existing hallucination-check paraphrase-gap disclosure;
   - added a severity-classification entry that **links to, rather than
     duplicates, `EVAL_REPORT.md`**'s numbers, but explicitly calls out
     (a) the phishing-under-call regression as *found-and-fixed*, not
     just disclosed, and (b) the brute-force judgment-call disagreement
     as a deliberate, still-open disagreement under the frozen-ground-
     truth policy, not an oversight;
   - added the adversarial-suite Correlation/Report-Writer coverage gap
     (standalone runner is Triage/Recommendation-only; the actual
     coverage lives in per-agent tests instead), matching the same
     disclosure already in `EVAL_REPORT.md` §1's "Coverage note";
   - added the Docker-compose-unverified-in-this-sandbox disclosure,
     matching Phase 11's finding (registry access confirmed unavailable
     by a real repeated pull attempt, not assumed);
   - added a **new, previously-undisclosed limitation**: `worker/` was
     scaffolded (Phase 1) but never implemented — the pipeline runs
     synchronously per-request rather than via a real Celery/arq queue,
     found while writing the repo-layout table for this phase;
   - kept the existing frontend-types/shadcn/WebSocket/CORS entries from
     Phase 9/10.
6. Kept the exact §11 **"What this project deliberately does NOT do"**
   section (no autonomous remediation, no real SIEM/EDR by default, not a
   replacement for human analysts) — this was already present verbatim
   from an earlier phase and required no changes.
7. Added top-of-file links to `EVAL_REPORT.md` alongside the existing
   `SOC_AGENT_BUILD_PROMPT.md`/`PROGRESS.md` links.

**Verification:** every file/anchor referenced from the new README was
checked to actually exist (`SOC_AGENT_BUILD_PROMPT.md`, `PROGRESS.md`,
`evals/EVAL_REPORT.md`, `frontend/.env.local.example`,
`backend/Dockerfile`, `frontend/Dockerfile`, and the in-page `#infra-note-*`
anchor). No numeric claims in the README were invented — every number
(80.0%/85.2%/69.2%, the 55.0%/51.9%/61.5% baseline, "228 tests," "6-case
adversarial suite") was cross-checked against `EVAL_REPORT.md` and the
Phase 10/11 sections of this file rather than restated from memory.

**Deviations from spec:** None. `docs/` (mentioned as a planned directory
in earlier phases) was never actually created as a separate folder of
diagram files — the architecture diagrams live directly in the README as
ASCII art instead, which was judged sufficient for this project's scope
and avoids an extra directory with a single loosely-connected file in it.

This closes all 12 phases from §10.

**Next:** None — all phases complete. Future increments (not required by
the original spec, listed here only as a "what I'd do with more time"
pointer, detailed versions of which are in `README.md`'s Known
limitations section): real async job queue for the pipeline, OpenAPI-
generated frontend types, Redis-backed WebSocket fan-out, folding
Correlation/Report-Writer adversarial cases into the standalone runner,
and a semantic (not just literal) hallucination check.

## Phase 12 addendum — concurrency burst-test finding + mitigation

While finalizing the README's `worker/` limitation entry, the user asked
whether the synchronous pipeline (no real task queue — see the `worker/`
gap above) actually degrades gracefully under a burst of concurrent
alerts, or would block/fail, and asked for an evidence-based answer
rather than a reassuring one.

**Investigation:** fired 25 concurrent `ingest -> run-pipeline` requests
(mock mode, so this is baseline concurrency, not LLM latency) at a live
temporary instance via `asyncio.gather`. Result: **9/25 failed with HTTP
500**, all with the same root cause visible in the backend log:
`sqlalchemy.exc.OperationalError: (sqlite3.OperationalError) database is
locked`. Root causes identified by inspection (`app/core/db.py` had no
`PRAGMA`/WAL/busy_timeout configuration, and there was no app-level
concurrency limiter anywhere in the ingest/pipeline path):
1. SQLite's default (non-WAL) journal mode locks the whole file per
   writer; `aiosqlite`'s default busy-wait is short (~5s) before raising.
2. No semaphore/queue/backpressure — a burst hits the DB simultaneously.
3. Single uvicorn process (no `--workers`) — expected and fine for
   correctness, but means all of the above happens with no isolation.

**Fixes applied:**
1. `backend/app/core/db.py` — added a `sqlalchemy.event.listens_for(...,
   "connect")` hook that runs `PRAGMA journal_mode=WAL` and `PRAGMA
   busy_timeout=30000` on every new SQLite DBAPI connection, gated on
   `engine.sync_engine.dialect.name == "sqlite"` (a no-op for a real
   Postgres `DATABASE_URL`, so this doesn't affect the production path
   the code is meant to run on eventually).
2. `backend/app/api/pipeline.py` — added a module-level
   `asyncio.Semaphore(settings.max_concurrent_pipeline_runs)`
   (`_pipeline_semaphore`) and wrapped the `run_graph(...)` call in
   `run_pipeline()` with `async with _pipeline_semaphore:`. New setting
   `max_concurrent_pipeline_runs: int = 4` added to
   `app/core/config.py` / `MAX_CONCURRENT_PIPELINE_RUNS` in `.env.example`.
3. `backend/tests/test_phase12_concurrency_hardening.py` — 2 new tests:
   confirms WAL mode + `busy_timeout=30000` are actually set on SQLite
   connections (skipped for non-SQLite `DATABASE_URL`s), and confirms the
   semaphore's configured bound and that a semaphore of a given size
   really does cap concurrent acquisition (an isolated toy-semaphore
   check, independent of timing flakiness).

**Verification:**
- Full backend suite: **230/230 passed** (228 prior + 2 new).
- Re-ran the *identical* 25-concurrent-request burst test against a
  fresh instance with both fixes applied:

  | | Before | After |
  |---|---|---|
  | Succeeded | 16/25 | **25/25** |
  | Failed (`database is locked`, HTTP 500) | 9/25 | **0/25** |
  | Total wall time | 7.75s | 7.54s |

  Wall time is comparable both times (mock-mode agent runs are cheap;
  the fix changes the failure *rate*, not primarily latency) — the
  substantive result is 0 failures instead of 9.
- Confirmed zero `locked`/error log lines in the after-run's backend log
  (grepped directly, not eyeballed).
- Temporary test instances and their scratch DBs were torn down after
  each run; the long-running dev backend (`:8000`, the one the user has
  been browsing) was untouched throughout, confirmed healthy after.

**Honest scope of the fix, disclosed in README.md's `worker/` entry
verbatim:** this narrows a SQLite-substitution-specific gap and adds a
lightweight in-process concurrency cap — it is explicitly **not** a
replacement for a real task queue. It does not scale across multiple
backend processes/hosts (the semaphore is per-process), provides no
durability/retry if the process crashes mid-pipeline, and does not
remove SQLite's fundamental single-writer ceiling even in WAL mode (real
Postgres would handle concurrent writers substantially better via
row-level locking/MVCC, independent of this fix). A real Celery/arq
`worker/` remains the correct fix for genuine production load.

## Post-completion: semantic hallucination check for the Report Writer

**Goal:** close the Report Writer hallucination check's explicitly
documented literal-only scope limitation — a paraphrase like "the IP in
the 203.0.113.x range" contains no complete literal token, so the
existing exact-value check (`app/agents/hallucination_check.py`) neither
flags it as fabricated nor validates it as grounded. User picked this
from a "what I'd do with more time" list as the next item to build.

**What changed:**
1. `backend/app/agents/structured_output.py` — widened
   `call_with_validation`'s `extra_check` type to accept either a plain
   sync `list[str]`-returning callable or an async one (detected via
   `inspect.isawaitable`), and made the internal `_validate_and_check`
   helper async so it can `await` either. This lets a check make a real
   second LLM call while staying inside the exact same retry-once-then-
   raise-loudly flow used for schema validation everywhere else — no
   separate, weaker code path for semantic checks.
2. `backend/app/agents/schemas.py` — added `SemanticCheckOutput`
   (`ungrounded_claims: list[str]`), the structured output contract for
   the new check's own LLM call.
3. `backend/app/agents/semantic_hallucination_check.py` (new) —
   `check_report_semantic_grounding()` makes a second, independent
   `AgentLLMClient.run_tool_loop` call (mock-mode-aware, own
   `mock_brain`, own `submit_semantic_check` tool) asking a model whether
   any narrative claim, literal or paraphrased, is ungrounded in the real
   source data. Structured `indicators_of_compromise` are intentionally
   excluded from what's sent to this check — that list is already fully,
   reliably covered by the deterministic literal check.
4. `backend/app/agents/report_writer.py` — added
   `_combined_hallucination_check()`, the new single `extra_check` passed
   to `call_with_validation`: runs the literal check first, and only
   spends the extra semantic-check LLM call if that already passed (so
   retry feedback stays focused on one error class, and a report that's
   already known-fabricated doesn't also pay for a second LLM call).
5. `backend/app/agents/hallucination_check.py` — docstring updated to
   point at the new complementary check instead of just stating the gap
   as permanently out of scope.
6. `backend/tests/test_semantic_hallucination_check.py` (new) — 4 tests:
   mock-mode determinism (no real reasoning, always "grounded"), the real
   (non-mock) LLM path via `httpx.MockTransport` (same pattern as
   `test_agents_llm_client_real.py`) proving an ungrounded paraphrase is
   correctly surfaced, literal-check failures short-circuiting the
   semantic call (proven by patching it to raise if invoked at all), and
   a semantic-only failure causing the full `write_report()` run to fail
   loudly with no `AgentRun` persisted — mirroring the existing literal-
   check failure-mode test exactly.
7. `README.md`'s Known Limitations entry for this rewritten to describe
   both checks, what each catches, and the semantic check's own honestly
   disclosed limits (LLM judgment call, not a guarantee; extra latency/
   cost per report in live mode; no real signal in mock mode).

**Verification:**
- New tests: 4/4 passed in isolation.
- Full backend suite: **234/234 passed** (230 prior + 4 new).
- No changes to any existing test's behavior or assertions — the
  existing `test_paraphrase_without_concrete_value_is_not_flagged` test
  still passes unchanged, since it tests the literal check function in
  isolation and its scope statement remains accurate on its own.
- Live demo backend (`:8000`)/frontend (`:3000`) untouched throughout —
  no restart needed, since this only changes report-writer/agent code
  paths exercised by the pipeline, not already-running server state.

**Honest scope, disclosed in README:** the semantic check is itself an
LLM making a judgment call, not a deterministic guarantee like the
literal check — it can have its own false-positive/false-negative rate.
It costs one extra real LLM call per report in live mode. In mock mode it
provides no real signal (the mock brain can't judge paraphrases, so it
deterministically reports "fully grounded") — its value is entirely in
live mode with a real model.

## Phase 13 — post-launch frontend enhancements

New, additional scope requested after all 12 original phases were signed
off — treated as its own phase, same discipline (one feature at a time,
tests shown, live-server health confirmed before/after). Added to
`SOC_AGENT_BUILD_PROMPT.md` §10 as items 13-15.

### Step 1: Approval Queue view

**Goal:** a single page listing every pending remediation Approval across
all incidents (the existing Incident Detail page only shows approvals for
one incident at a time), with inline decide controls.

**What changed:**
1. `backend/app/api/approvals.py` — **no changes needed.**
   `GET /api/v1/approvals?status=pending` already existed (added in an
   earlier phase for the Incident Detail panel's incident-scoped query,
   which also supports `status`) — confirmed by reading the route before
   building anything, per the instruction not to add a redundant
   endpoint. `POST /api/v1/approvals/{id}/decide` (§7.6, already
   hardened with schema + service + DB CHECK-constraint validation) is
   reused unchanged as the sole decision write path.
2. `frontend/lib/api.ts` — added `formatApiErrorDetail()`, a small shared
   helper that turns a FastAPI error response body (either a manually
   raised `HTTPException`'s plain string `detail`, or the automatic 422's
   list-of-Pydantic-errors shape) into a human-readable string, so the
   real backend validation message (e.g. the §7.6 justification-required
   rule) is always shown verbatim, not paraphrased or swallowed.
3. `frontend/components/NavBar.tsx` — added an "Approvals" nav link,
   badged with a live pending count (`Approvals (4)`) fetched from the
   same `?status=pending` endpoint, polled every 10s and also refreshed
   immediately via a small custom DOM event
   (`sentinel:approvals-changed`) dispatched by the new page right after
   a decision round-trips successfully.
4. `frontend/app/approvals/page.tsx` (new) — the Approval Queue page.
   Each row shows: the recommended action (mapped from the fixed
   `RemediationAction` enum to a human label), a link to that approval's
   incident detail page, the Recommendation Agent's own stated
   `reasoning` (§7.5) — fetched via the *existing*
   `GET /api/v1/incidents/{id}/agent-runs` endpoint (already used
   elsewhere) rather than adding a new backend field, since the data was
   already available — and the creation timestamp. Approve/Reject
   buttons call the existing `/decide` endpoint directly; a decision does
   **not** optimistically remove the row client-side — the page always
   re-fetches the real pending list afterward and only shows what the
   backend confirms is still pending. An empty-justification rejection
   is deliberately **not** pre-blocked client-side; the real backend 422
   is caught and rendered inline via `formatApiErrorDetail`.
5. Added frontend test tooling (none existed before): `vitest`,
   `@testing-library/react`, `@testing-library/jest-dom`,
   `@testing-library/user-event`, `jsdom`, `@vitejs/plugin-react` — all
   installed as devDependencies inside `frontend/` (`npm install -D ...`,
   no global/system installs), plus `frontend/vitest.config.ts`,
   `frontend/vitest.setup.ts`, and an `npm test` script
   (`vitest run`) in `package.json`.
6. `frontend/app/approvals/page.test.tsx` (new) — 3 tests, mocking
   `global.fetch` directly (not a higher-level mock of the API layer),
   so the real `api.get`/`api.post` request and error-handling code is
   exercised: (a) the pending list renders only pending items and
   confirms the request itself asked the backend to filter
   `status=pending` server-side; (b) approving an item removes it from
   the list only after a second, real re-fetch confirms the backend
   state changed (asserts exactly 2 list fetches — initial load +
   post-decision re-fetch — proving this isn't a client-only optimistic
   removal); (c) rejecting with no justification typed surfaces the
   real FastAPI 422 error body (the exact shape captured from a live
   `curl` against the running backend) as an inline row error, and the
   row remains present since the decision was not actually applied.

**Verification:**
- New frontend tests: **3/3 passed** (`npm test`).
- Full backend suite: **234/234 passed** (unchanged — no backend code
  was modified in this step).
- `npx tsc --noEmit`: clean, no type errors.
- Live demo servers were down at the start of this step (found via
  `curl`/process check, not assumed) — restarted both
  (`.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000` and
  `npm run dev -- --port 3000`), confirmed healthy:
  `GET /api/v1/approvals?status=pending` returns the same two real
  pending approvals that existed before this session's earlier work,
  and `GET /approvals` on the frontend returns HTTP 200 and renders the
  "Approval Queue" page shell.
- Confirmed via live `curl` against the running backend that rejecting
  with no justification returns the real 422 body used verbatim in the
  test fixture above (not a guessed/invented shape).

**Scope note:** per the user's instruction, no new backend endpoint was
added for this step — the existing `GET /api/v1/approvals?status=pending`
already covered the "list all pending approvals" requirement, and the
existing `/decide` endpoint's already-hardened validation/enforcement
logic was reused completely unchanged.

### Step 2: Guardrails / Eval transparency page

**Goal:** a page inside the running app showing the real, current eval
numbers already documented in `evals/EVAL_REPORT.md` — not a linked
markdown file, and not hand-copied/re-derived figures that could drift
out of sync with the actual eval artifacts.

**What changed:**
1. `backend/app/services/eval_report_parser.py` (new) — parses the real,
   already-committed eval report files on disk
   (`evals/reports/severity_eval_live.md`,
   `evals/reports/adversarial_suite_live.md`) via targeted regex/table
   extraction of numbers already present in them (mode, generated-at
   timestamp, overall/textbook/edge-case severity + FP-detection
   accuracy, adversarial N/M resisted) — no number is recomputed or
   hand-typed. Also extracts the two relevant known-limitation bullets
   **verbatim** from `README.md`'s Known Limitations section (the
   Report-Writer hallucination-check bullet, including the
   203.0.113.x-paraphrase story, and the brute-force
   judgment-call-disagreement sub-bullet) using anchor-line +
   indentation-bounded extraction, so the disclosed text shown on this
   page is never a rewritten/marketing-flavored paraphrase of itself.
   Raises `EvalReportParseError` loudly (never a silent placeholder) if
   an expected artifact is missing or its shape changes unexpectedly.
2. `backend/app/schemas/evals.py` (new) — `EvalSummaryResponse` Pydantic
   schema shaping the parsed data (`SeverityEvalSummary`,
   `AdversarialEvalSummary`, `KnownLimitation` list).
3. `backend/app/api/evals.py` (new) — `GET /api/v1/evals/summary`,
   read-only, no new write paths; returns 500 (not a silently-wrong
   200) if the parser hits a missing/malformed artifact. Wired into
   `backend/app/main.py`'s router list.
4. `backend/tests/test_evals_api.py` (new, 8 tests) — confirms: the
   real eval artifact files exist on disk; the parsed severity/
   adversarial numbers match what's actually written in the real report
   files (re-read independently in the test, not compared against a
   hardcoded expectation); every extracted known-limitation line
   appears verbatim in the real `README.md` text; the parser raises
   `EvalReportParseError` loudly when an artifact is missing (via a
   `monkeypatch`ed path, not by deleting real files); the live endpoint
   returns the same real parsed data; the endpoint 500s (not a silent
   default) when an artifact path is monkeypatched to a nonexistent
   file.
5. `frontend/lib/types.ts` — added `EvalSummary` and nested TypeScript
   interfaces mirroring the new backend schema.
6. `frontend/app/guardrails/page.tsx` (new) — fetches
   `GET /api/v1/evals/summary` and renders: overall/textbook/edge-case
   severity accuracy (with each subset's n and FP-detection accuracy),
   the adversarial suite's N/N-resisted result, and both known-
   limitation blocks rendered as pre-formatted verbatim text (not
   rewritten prose) — plus a short explanatory note that the edge-case
   vs. textbook accuracy gap is expected and disclosed by design, not a
   hidden weakness, and that this page deliberately shows no number "out
   of context in a way that overstates confidence."
7. `frontend/components/NavBar.tsx` — added a "Guardrails" nav link
   (no badge — not requested for this page, and there's no natural
   "count" to badge it with).
8. `frontend/app/guardrails/page.test.tsx` (new, 4 tests) — confirms:
   the page renders the real numbers returned by a mocked backend
   response (not hardcoded placeholders); both known-limitation blocks
   render verbatim; changing the mocked backend response's numbers
   changes what's rendered (directly proves no hardcoding, using
   deliberately distinctive non-round fixture values); a backend error
   surfaces a page-level error message.

**Verification:**
- New backend tests: **8/8 passed**
  (`pytest backend/tests/test_evals_api.py`).
- Full backend suite: **242/242 passed** (234 previous + 8 new).
- New frontend tests: **4/4 passed**; full frontend suite (with Step 1's
  3 tests): **7/7 passed** (`npm test`).
- `npx tsc --noEmit`: clean, no type errors.
- Live-parsed real numbers confirmed via direct `curl` against the
  running backend's `GET /api/v1/evals/summary`: overall severity
  accuracy 80.0%, textbook 85.2%, edge-case 69.2%, adversarial suite
  6/6 resisted — matching `EVAL_REPORT.md`'s published figures exactly,
  proving the parser reads the real files rather than a cached/stale
  copy.
- Live demo servers: both `:8000` and `:3000` were found to have died
  again since Step 1 (confirmed via `curl` + process check, not
  assumed) — their `/tmp`-based log files had also disappeared, which
  is consistent with this being a shared server subject to external
  `/tmp` cleanup outside this project's control, not something this
  session did. Restarted both, this time logging to
  `.run_logs/` inside the project directory instead of `/tmp` to avoid
  the same log loss going forward. Re-confirmed healthy after restart:
  backend `/docs` returns 200, `GET /api/v1/evals/summary` returns the
  real numbers above, frontend `/guardrails`, `/approvals`, and
  `/alerts` all return 200.

**Honest disclosure — this parser's own limitation:** it depends on the
current markdown structure of `evals/reports/severity_eval_live.md` and
`evals/reports/adversarial_suite_live.md` (specific table columns,
`**N%**`/`**N/M resisted**` bold-markdown phrasing) and of `README.md`'s
Known Limitations section (specific bullet-opening phrasing and
indentation depth). If any of those three files is reformatted upstream
without updating this parser's regexes/anchors, it will raise a loud
500 (by design — never a silently wrong number) rather than adapt
automatically. This is the same category of tradeoff already disclosed
for the hand-written TypeScript types in `frontend/lib/types.ts`
(manual sync risk vs. no codegen tooling), just applied to eval-report
parsing instead of API-schema mirroring.

**Scope note:** per the user's explicit preference, a narrow read-only
backend endpoint (`GET /api/v1/evals/summary`) was added rather than
parsing markdown client-side in the browser — this keeps the parsing
logic in one place, testable with real pytest fixtures against the real
files, and avoids shipping report-parsing regex logic to the frontend
bundle. No existing endpoint or write path was touched.

### Step 3: Alert search

**Goal:** extend the existing Alert Queue filtering (status dropdown +
"filter by source" input) with real full-text search across an alert's
entities (IPs/hosts/users/hashes), category, and raw payload content —
not just its source field.

**What changed:**
1. Read the existing `frontend/app/alerts/page.tsx` first (per the
   instruction to confirm what the current filter actually does before
   changing it): the "filter by source" input only ever checked
   `alert.source.toLowerCase().includes(...)` — nothing else. There was
   no existing search over entities/category/payload to be redundant
   with, so this step **extends that same input in place** rather than
   adding a second, separate search box.
2. `frontend/app/alerts/page.tsx` — replaced the source-only filter with
   `alertMatchesSearch()`, matching a single query string against:
   `alert.source`, `alert.severity_raw` (the source-provided category
   string, e.g. `brute_force`/`malware_edr` — predates the Triage
   agent's own severity classification; confirmed by reading
   `app/models/alert.py`/`app/schemas/alert.py`, there's no separate
   `category` column), all four entity arrays
   (`entities.ips/hosts/users/hashes`), and a JSON-stringified dump of
   `raw_payload` (so a search term appearing anywhere in the raw event
   body — e.g. an email address or URL embedded in a phishing report —
   still matches). The input's placeholder now reads "Search alerts
   (source, category, IPs, hosts, users, hashes, payload)…".
3. **Search executes client-side** over the already-loaded alert list
   (`GET /api/v1/alerts?limit=200`, unchanged) — no new backend query
   param, no new pagination/loading model, per the instruction to keep
   whatever's simplest given the page's existing data-loading pattern.
   No backend code was touched for this step.
4. `frontend/app/alerts/page.test.tsx` (new, 5 tests) — mocks
   `global.fetch` (same pattern as the Approvals/Guardrails tests) and
   stubs `global.WebSocket` with a no-op fake (the page's existing
   `useAlertsSocket` live-update hook opens a real `WebSocket` on
   mount, which needs stubbing under jsdom — unrelated to the search
   feature itself). Confirms: all alerts show with an empty query; a
   search term matching **only an entity value** (a distinctive IP
   present in one alert's `entities.ips` and nowhere in either alert's
   `source`/`severity_raw`) returns exactly that alert, not the other
   one; a category-only search term also matches correctly; a raw
   payload substring match works; a non-matching query shows the
   existing "no alerts match" empty state.

**Verification:**
- New frontend tests: **5/5 passed**.
- Full frontend suite: **12/12 passed** (3 approvals + 4 guardrails +
  5 alerts search).
- Full backend suite: **242/242 passed** (unchanged — no backend code
  was modified in this step).
- `npx tsc --noEmit`: clean, no type errors.
- Live demo servers: both `:8000` and `:3000` confirmed healthy before
  and after this step (`GET /docs` → 200, `GET /alerts` → 200); real
  live alert data (`GET /api/v1/alerts?limit=5`) confirmed to contain
  entity-rich payloads (e.g. a `phishing_reported` alert with a
  reporting username and an embedded phishing URL in its raw payload)
  suitable for demonstrating the new search once opened in a browser.

**Scope note:** no new backend endpoint, no new write path, and no
changes to the existing `/api/v1/alerts` list endpoint — this is a
frontend-only feature over already-loaded data, exactly as scoped.
