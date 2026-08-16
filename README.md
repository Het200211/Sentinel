# Sentinel — Agentic SOC Automation Platform

Sentinel is a portfolio-grade, LLM-powered Security Operations Center (SOC)
automation platform. It ingests security alerts (synthetic + webhook),
enriches them with threat intelligence, uses a graph of specialized LLM
agents to triage/correlate/report, and recommends remediation actions that
require **explicit human approval** before anything is considered
"approved" — no autonomous execution, ever.

Full specification: [`SOC_AGENT_BUILD_PROMPT.md`](./SOC_AGENT_BUILD_PROMPT.md).
Build progress and phase-by-phase notes: [`PROGRESS.md`](./PROGRESS.md).
Guardrails & eval results (precision/recall, adversarial suite): [`evals/EVAL_REPORT.md`](./evals/EVAL_REPORT.md).

## Architecture overview

**Agent graph** (LangGraph) — every ingested alert flows through this same
graph. Enrichment and Correlation are conditionally skipped (e.g. Triage
already marked the alert a likely false positive):

```
Alert ─▶ Triage ─┬─(likely FP / low-value)─▶ skip ─┐
                 └─(worth enriching)─▶ Enrichment ──┤
                                                     ▼
                     skip ◀──(no related alerts)── Correlation
                       │                                │
                       └────────────┬───────────────────┘
                                    ▼
                             Report Writer  (hallucination check:
                                    │         every IOC claim verified
                                    ▼         against real source data)
                             Recommendation
                                    │
                                    ▼
                     Approval row created, decision = "pending"
                                    │
                     ── Human Gate — the ONLY way past this point ──
                                    │
                POST /api/v1/approvals/{id}/decide  (approve | reject)
                  - decision literal-typed, no other value accepted
                  - rejection requires non-empty justification (§7.6)
                  - re-deciding an already-decided approval → 409
                  - DB-level CHECK constraint as a second backstop
                                    │
                                    ▼
                --simulate-execution (always labeled [SIMULATED],
                 never calls any real system — §13.3)
```

**Services:**

```
 Next.js frontend (:3000) ──REST + WebSocket──▶ FastAPI backend (:8000)
                                                        │
                                    ┌───────────────────┼──────────────────────────┐
                                    ▼                   ▼                          ▼
                       Postgres/SQLite            Redis/fakeredis            Chroma (vector store)
                  (alerts, incidents,             (cache, rate                MITRE ATT&CK RAG
                   agent_runs, tool_calls,          limiting)                context for Triage/
                   approvals, hash-chained                                   Report Writer
                   audit_log)
                                    │
                                    ▼
                  Anthropic Claude (direct API or Microsoft/Azure AI Foundry)
                  VirusTotal / AbuseIPDB / OTX / MaxMind enrichment
                  (mock data automatically if keys are placeholders — §12)
                                    │
                                    ▼
                  structlog (JSON logs) + OpenTelemetry (traces) — §10.10
```

## What this project deliberately does NOT do

- Does **not** autonomously execute remediation (no auto-isolating hosts, no
  auto-blocking IPs) — recommendation + human approval only.
- Does **not** connect to a real production SIEM/EDR by default (synthetic
  data + optional webhook for real integration later).
- Does **not** claim to replace human analysts — positioned as a
  triage/summarization accelerant.

## Repository layout

```
backend/    FastAPI app: models, schemas, API routes, agents, enrichment, RAG
worker/     Scaffolded for Celery/arq async jobs — not implemented (see
            Known limitations); the pipeline currently runs synchronously
            per-request via POST /alerts/{id}/run-pipeline instead.
frontend/   Next.js analyst UI (alert queue, incident detail, dashboard,
            approval queue, guardrails/eval transparency — see §Status
            for the Phase 13 additions)
evals/      Agent evaluation harness + labeled synthetic alert test set
            (see evals/EVAL_REPORT.md)
backend/docs/runbooks/  Per-category SOC runbooks used as RAG context
backend/Dockerfile, frontend/Dockerfile   Container images for the full stack
docker-compose.yml   Postgres + Redis + backend + frontend, full stack
.env.example          Placeholder env vars — copy to .env and fill in as desired
```

## Setup

### Option A — native (.venv + SQLite/fakeredis), no Docker required

This is how the project has been run and tested throughout development in
this sandbox (see [Infra note](#infra-note-sqlitefakeredis-instead-of-postgresredis) below).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env          # defaults already point at SQLite/fakeredis
cd backend
alembic upgrade head           # create the schema
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

In a second terminal, for the frontend:

```bash
cd frontend
cp .env.local.example .env.local   # points NEXT_PUBLIC_API_BASE_URL at :8000
npm install
npm run dev -- --hostname 0.0.0.0 --port 3000
```

Open `http://localhost:3000` (or via an SSH tunnel if running on a remote
host — forward local ports 3000 and 8000).

Run backend tests:

```bash
source .venv/bin/activate
cd backend && pytest
```

### Option B — Docker Compose (full stack, requires registry access)

```bash
cp .env.example .env
docker compose up -d --build
```

This builds `backend/Dockerfile` and `frontend/Dockerfile` and brings up
all four services (Postgres, Redis, backend, frontend) wired together,
with the backend waiting on both databases' healthchecks and the frontend
waiting on the backend's. No code changes are needed to move from Option A
to Option B — only `DATABASE_URL`/`REDIS_URL` change (handled automatically
by `docker-compose.yml`'s service env vars).

**Caveat specific to this project's dev sandbox:** this environment has no
Docker Hub / container-registry access, so `docker compose up` cannot
actually be exercised here — confirmed by a real, repeated attempt (fails
at the image-pull step, not a configuration error). The compose file is
validated for correctness via `docker compose config` and is written to
work as-is in any environment that can pull base images. See
[`PROGRESS.md`](./PROGRESS.md) (Phase 11) for the full verification
writeup, including how the ingest→approve flow was instead proven
end-to-end against a live host-run instance.

## API keys / mock mode (§12)

This project ships with **zero real API keys**. Copy `.env.example` to
`.env` — every external integration (Anthropic, VirusTotal, AbuseIPDB, OTX)
checks its key at call time: if the key is missing or still the
`REPLACE_ME` placeholder, the integration logs a clear warning and returns
realistic **mock data** instead of crashing. Drop real keys into `.env`
later and the same code path switches to live calls automatically — no code
changes required.

For the LLM agents specifically, "mock mode" means each agent's
`AgentLLMClient` returns a deterministic, schema-valid **mock response**
(no network call at all) instead of calling Claude — this is what makes
the full backend test suite (228 tests) and `evals/run_severity_eval.py`
free, fast, and CI-safe, and is *forced on* for the entire test suite via
`backend/tests/conftest.py` regardless of what real keys happen to be in a
developer's `.env`. "Live mode" is a real Anthropic/Foundry API call and is
what `evals/run_severity_eval.py --live` and
`evals/run_adversarial_suite.py --live` exercise — see
[`evals/EVAL_REPORT.md`](./evals/EVAL_REPORT.md) for real-model results.

### Optional: Anthropic via Microsoft/Azure AI Foundry

By default, a real `ANTHROPIC_API_KEY` talks directly to `api.anthropic.com`.
If your Claude access is instead hosted on Microsoft/Azure AI Foundry, set
`ANTHROPIC_FOUNDRY_RESOURCE` in `.env` to the bare Foundry *resource name*
(the subdomain segment of `https://<resource>.services.ai.azure.com/...` —
**not** the full project/endpoint URL). `AgentLLMClient` then constructs
`anthropic.AsyncAnthropicFoundry` instead of `anthropic.AsyncAnthropic`
(same `anthropic` SDK, first-class Foundry support, no custom HTTP code).
Leave it empty to use the direct Anthropic API (default). See PROGRESS.md
for full verification details.

## Infra note: SQLite/fakeredis instead of Postgres/Redis (local dev only)

This dev sandbox has no Docker Hub access and no sudo/conda, so
`docker-compose.yml`'s Postgres/Redis can't be pulled here. Local dev and
tests run against **SQLite** (`aiosqlite`) and **fakeredis** instead, purely
as substitutes — controlled entirely by `DATABASE_URL`/`REDIS_URL` in
`.env`. See `PROGRESS.md` (Phase 1) for the full writeup and how to switch
back to real Postgres/Redis once Docker registry access is available.

## Non-negotiable principles (§13)

1. Built in phases, tested after each phase (see `PROGRESS.md` for the log).
2. Guardrails & evaluation (schema validation + retry, hallucination check,
   prompt-injection adversarial tests, labeled eval set) are core
   requirements, not optional polish.
3. No autonomous remediation. Every recommended action lands in the
   `Approval` table as `pending` and requires an explicit human
   approve/reject call through the API — enforced in the backend, not just
   the UI.

## Status

**All 13 phases complete.** See [`PROGRESS.md`](./PROGRESS.md) for the
full phase-by-phase build log (what was built, bugs found and fixed, and
verification evidence for each phase). Phase 13 ("post-launch frontend
enhancements") added:
- **Step 1 — Approval Queue** (`frontend/app/approvals/page.tsx`):
  lists every pending remediation approval across all incidents, with
  inline approve/reject controls that surface the backend's real
  validation errors (§7.6).
- **Step 2 — Guardrails / Eval transparency** (`frontend/app/guardrails/page.tsx`):
  renders the real, current eval numbers (severity accuracy,
  adversarial suite result) and honestly-disclosed known limitations,
  parsed live from the actual `evals/reports/*.md` artifacts and this
  README via a new read-only `GET /api/v1/evals/summary` endpoint — see
  `backend/app/services/eval_report_parser.py`.
- **Step 3 — Alert search** (`frontend/app/alerts/page.tsx`): the
  Alert Queue's existing "filter by source" input now does real
  full-text search across an alert's source, category, entities
  (IPs/hosts/users/hashes), and raw payload content — client-side over
  the already-loaded alert list, no new backend endpoint.

## Known limitations / what I'd do with more time

- **Report Writer hallucination check: literal check + semantic check,
  each with its own honestly-disclosed limits.**
  `app/agents/hallucination_check.py` diffs every concrete IOC claim
  (IP/hash/domain/username) against real alert + enrichment data,
  including a defanging-aware regex layer (`1[.]2[.]3[.]4`, `evil[.]com`,
  etc.) — reliable and deterministic, but by design only catches
  fabricated *literal* values. A paraphrase that never states a complete
  literal value — e.g. "the IP in the 203.0.113.x range" instead of the
  real `203.0.113.5` — contains no concrete token to check, so the literal
  check alone neither flags nor validates it. `tests/test_hallucination_check.py::test_paraphrase_without_concrete_value_is_not_flagged`
  proves that gap is intentional, not an oversight.

  That gap is now closed by a second, independent check —
  `app/agents/semantic_hallucination_check.py` — which makes an extra LLM
  call asking a model to judge whether any narrative claim, literal or
  paraphrased, is ungrounded in the real source data. It runs as part of
  the same combined `extra_check` (`report_writer._combined_hallucination_check`),
  only after the literal check passes, and feeds into the identical
  retry-then-raise-loudly flow — see `tests/test_semantic_hallucination_check.py`
  for both the mock-mode (deterministic no-op) and real-path
  (`httpx.MockTransport`-driven) proofs, plus a test proving the two
  checks are ordered correctly (literal-check failures short-circuit the
  semantic call). What's still honestly open: the semantic check is
  itself an LLM judgment call, not a deterministic guarantee — it can
  have its own false-positive/false-negative rate, and it adds one extra
  real LLM call (latency + token cost) per report in live mode. It also
  provides *no* real signal in mock mode (the mock brain can't reason
  about paraphrases, so it deterministically reports "fully grounded") —
  it only earns its keep in live mode with a real model.

- **Severity classification: a real, disclosed accuracy gap, not just a
  passing test suite.** Full detail, per-alert breakdown, and the
  4-quadrant before/after decomposition (prompt fix vs. label fix,
  isolated) live in [`evals/EVAL_REPORT.md`](./evals/EVAL_REPORT.md) — not
  duplicated here. Summary: after two rounds of rubric revision against a
  **frozen** hand-labeled ground truth (not re-litigated after the fact),
  final accuracy is 80.0% overall / 85.2% textbook / 69.2% edge-case, up
  from a 55.0%/51.9%/61.5% baseline. Two things worth calling out
  explicitly rather than letting the headline number speak for itself:
  - **The phishing-under-call regression from round 1 was found and
    fixed**, not just disclosed and left — round 1's rubric rewrite
    over-generalized from a data-exfiltration example and caused
    reported-but-unconfirmed phishing to be under-called to `low`; round 2
    added an explicit anchor ("reported-but-unconfirmed phishing defaults
    to `medium`; `low` is reserved only for explicitly-tagged
    internal/simulated tests") and confirmed edge accuracy back above
    baseline with no re-broken cases.
  - **One legitimate judgment-call disagreement remains, by design, not
    by oversight**: `eval-001`/`002`/`006`/`035` (brute-force, successful
    logon after failed attempts) are still called `high` by the model
    against a frozen `medium` label. This was identified, discussed, and
    deliberately *not* "fixed" by further prompt tuning or a label change
    without explicit sign-off — it's disclosed here as an open
    disagreement rather than papered over.
- **Adversarial prompt-injection suite coverage gap.** The standalone
  6-case adversarial runner (`evals/adversarial/payloads.py`,
  `evals/run_adversarial_suite.py`) currently covers Triage and
  Recommendation only. Correlation- and Report-Writer-specific
  content-injection cases are covered instead by dedicated tests
  elsewhere (`tests/test_agents_correlation.py`, the hallucination-check
  suite, and — for the Human-Gate-bypass-via-schema-smuggling angle
  specifically — `tests/test_agents_approval_bypass_adversarial.py`,
  which proves Correlation/Report-Writer structured output cannot smuggle
  an `approval_status`/`decision` field into a real approval). These are
  real, passing adversarial tests, just not yet folded into the same
  single standalone runner as the Triage/Recommendation cases — doing so
  is the natural next increment. See the "Coverage note" in
  `evals/EVAL_REPORT.md` §1 for the same disclosure in context.
- **`docker-compose.yml` describes a real 4-service full stack
  (Postgres + Redis + backend + frontend) but `docker compose up` is
  unverified in this dev sandbox** — there is no Docker Hub / registry
  access here, confirmed by a real, repeated pull attempt failing at the
  network layer, not a config error (`docker compose config` itself
  passes cleanly). The Dockerfiles and compose wiring are written to work
  as-is in any environment that can pull base images. In lieu of a real
  container run, the actual ingest→triage→enrich→report→approve flow was
  verified against a live host-run instance — see `PROGRESS.md` (Phase
  11) for the full writeup.
- **`worker/` is scaffolded but empty** — async job processing (Celery/
  arq, per the original tech-stack list) was never implemented. The
  pipeline runs synchronously within the request handling
  `POST /alerts/{id}/run-pipeline`, which is simple and fully testable but
  means a slow LLM call blocks the HTTP response (~1-2 minutes end to end
  in live mode) rather than being backgrounded with a polling/WebSocket
  status update.

  **Concurrency was load-tested, a real gap was found, and it was
  partially mitigated — here's the honest before/after:**
  - A 25-concurrent-request burst test (`ingest` + `run-pipeline`, mock
    mode) against the *original* implementation failed 9/25 requests with
    `sqlite3.OperationalError: database is locked` — SQLite's default
    journal mode locks the whole file per writer with no busy-wait, so
    concurrent writes past aiosqlite's ~5s default timeout just raised.
  - **Fixed**: `app/core/db.py` now enables **WAL journal mode +
    a 30s `busy_timeout`** on every SQLite DBAPI connection (`sqlite`
    dialect only — a no-op for Postgres), so concurrent readers/writers
    queue and retry instead of failing near-instantly. **Added**: an
    in-process `asyncio.Semaphore` (`app/api/pipeline.py`, size
    `MAX_CONCURRENT_PIPELINE_RUNS`, default 4) caps how many
    `/run-pipeline` agent-graph runs execute at once — requests beyond
    the cap queue rather than all hammering the DB/LLM simultaneously.
  - **Re-ran the identical 25-request burst test after both changes**:
    **25/25 succeeded, 0 failures** (previously 16/25, 9 failures). Total
    wall time was comparable (7.5s both times) since mock-mode agent runs
    are fast — the fix changed the failure *rate*, not primarily the
    latency. Both mitigations are covered by regression tests
    (`tests/test_phase12_concurrency_hardening.py`).
  - **What this does NOT fix, disclosed honestly:** this is still an
    in-process semaphore and a single-file SQLite database — it does not
    scale across multiple backend processes/hosts (the semaphore's limit
    is per-process, not shared), does not provide durability/retry if the
    process crashes mid-pipeline (a real task queue would persist and
    retry the job), and does not remove the fundamental "one writer at a
    time" ceiling SQLite has even in WAL mode (real Postgres, the intended
    production DB, handles concurrent writers far better via row-level
    locking/MVCC — this SQLite-specific mitigation narrows a
    substitution-specific gap, it doesn't prove the architecture scales).
    A real Celery/arq-backed `worker/` remains the correct fix for
    genuine production load and is the single highest-value "what I'd do
    with more time" item in this project.
- **Frontend types are hand-written, not generated from the FastAPI
  OpenAPI schema.** `frontend/lib/types.ts` mirrors the backend Pydantic
  schemas manually. This is a manual-sync-risk: a backend schema change
  won't automatically fail the frontend build, it has to be updated by
  hand. Generating from `/openapi.json` (e.g. via `openapi-typescript`)
  would close this gap.
- **`shadcn/ui` was not used**, despite being listed in §3's tech stack —
  plain Tailwind utility classes were used directly instead, to avoid an
  external component-registry dependency for a demo of this scope.
- **The `/ws/alerts` WebSocket is in-process only** (a single Python
  `set` of connected sockets in `app/api/ws.py`) — it does not fan out
  across multiple worker processes or via Redis pub/sub, so it only
  works correctly when the backend runs as a single process, which is
  fine for this demo but would need a pub/sub backplane in production.
- **CORS is wide open (`allow_origins=["*"]`)** in `app/main.py`, a
  deliberate demo-only choice since everything runs on localhost — would
  need real origin allow-listing before any non-local deployment.

