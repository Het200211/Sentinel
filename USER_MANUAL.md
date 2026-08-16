# Sentinel — User Manual

This is a plain-language walkthrough for using Sentinel as an analyst,
written for someone who hasn't touched the project before. For technical
architecture, build history, and eval numbers, see
[`README.md`](./README.md), [`PROGRESS.md`](./PROGRESS.md), and
[`evals/EVAL_REPORT.md`](./evals/EVAL_REPORT.md) — this document is
purely "how do I click around and use it."

---

## 1. What Sentinel actually does

Sentinel is a mock Security Operations Center (SOC) automation platform.
Think of it as a junior analyst that never sleeps:

1. A raw security **alert** comes in (e.g. "5 failed logins then a
   success from host WS-042").
2. An AI agent pipeline automatically **triages** it (assigns a
   severity), **enriches** it (checks IPs/hashes against threat intel),
   **correlates** it with other alerts into an **incident** if related,
   writes a plain-English **report**, and **recommends** a remediation
   action (e.g. "isolate this host").
3. Sentinel **never takes that action itself.** The recommendation sits
   in an **Approval Queue** until a real human clicks Approve or Reject.
   This human-in-the-loop gate is a hard rule of the whole project, not
   a UI nicety — even the backend enforces it (§13 of the build spec).

Everything you can do lives behind four browser pages, described below.

---

## 2. Getting it running

You likely already have this running via a previous session, but if you
ever need to start fresh, from the project root (`/export/katharotiyah/project`):

```bash
# Terminal 1 — backend (FastAPI)
cd backend
source ../.venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — frontend (Next.js)
cd frontend
npm run dev -- --port 3000
```

Then, if you're connecting over SSH, open a tunnel from **your own
machine** (not this server) so your browser can reach it:

```bash
ssh -L 3000:localhost:3000 -L 8000:localhost:8000 <your-user>@<this-server>
```

Once both are up and the tunnel is active, open in your browser:

| Page | URL |
|---|---|
| Alert Queue (home) | `http://localhost:3000/alerts` |
| Dashboard | `http://localhost:3000/dashboard` |
| Approval Queue | `http://localhost:3000/approvals` |
| Guardrails / Eval Transparency | `http://localhost:3000/guardrails` |
| Incident Detail | `http://localhost:3000/incidents/<incident-id>` (linked from other pages, not typed directly) |
| Backend API docs (Swagger) | `http://localhost:8000/docs` |

If a page won't load, first check both processes are actually running
(`ps aux | grep -E "uvicorn|next"`) and that your SSH tunnel is active —
this is the most common cause of "can't reach this page."

**No real API keys are required to use this.** Sentinel ships in
**mock/degraded mode** by default (see `.env.example` — every external
integration like Anthropic/VirusTotal/AbuseIPDB is optional; without a
real key it just returns clearly-labeled deterministic mock data instead
of failing).

---

## 3. Walkthrough: your first 5 minutes

### Step 1 — Generate some data

Real SOC alerts obviously aren't sitting around waiting for you, so
Sentinel can generate realistic synthetic ones.

1. Open **Alert Queue** (`/alerts`).
2. Click **"Generate demo alerts"** (top right). This creates 5 random
   synthetic alerts (phishing, brute-force, malware, data exfiltration,
   suspicious outbound traffic, etc.) with realistic-looking payloads,
   IPs, hostnames, and usernames.
3. You'll see them appear in the table immediately — each one has:
   - **Event time** — when the underlying event supposedly happened.
   - **Source** — which system reported it (e.g. `synthetic_generator`).
   - **Category** — a colored badge (its initial claimed severity/category).
   - **Status** — starts as `new`.
   - **Entities** — hostnames/IPs pulled out of the payload.
   - **Incident** — "none yet" until this alert gets correlated into one.

### Step 2 — Run the pipeline on an alert

Every alert with status `new` has a **"Run pipeline"** button on the
right. Click it.

This kicks off the full agent chain in one synchronous call:
**Triage → Enrichment → Correlation → Report Writer → Recommendation →
Approval creation.** It usually finishes in a few seconds (mock mode) or
up to ~10-20 seconds if you're running with a real LLM key configured.

After it finishes:
- The alert's **status** changes (e.g. to `triaged` or `correlated`).
- If it got grouped with other related alerts, an **Incident** link
  appears — click it to see the full incident detail page (see §4).
- A new item appears in the **Approval Queue** (see §5) — because a
  recommendation was made and is now waiting for a human decision.

### Step 3 — Look at the Incident it created

Click **"view incident"** on any alert that has one. You'll see:
- The incident's overall severity and status.
- Every alert grouped into it.
- The AI-generated **incident report** (executive summary, timeline,
  indicators of compromise, MITRE ATT&CK mapping, impact assessment).
- The **Recommendation Agent's** suggested action and its reasoning.
- An inline **Approve / Reject** panel for that incident's pending
  approval, if any.

### Step 4 — Approve or reject the recommendation

Go to **Approval Queue** (`/approvals`) — this is the single place that
lists *every* pending approval across *all* incidents at once (the
Incident Detail page only shows the one for that specific incident).

Each row shows:
- The recommended action (e.g. "Block IP at firewall").
- A link to the incident it came from.
- The Recommendation Agent's own stated reasoning (why it suggested this).
- When it was requested.

You have two choices per row:
- **Approve** — click it, optionally after typing something in the
  justification box (not required for approval).
- **Reject** — you **must** type a non-empty justification first. If you
  click Reject with an empty box, the backend itself refuses the
  request and Sentinel shows you the real error message inline (this is
  intentional — rejections must always be justified, by design, not by
  UI politeness).

Once you decide, the row disappears from the pending list (Sentinel
re-checks with the real backend before removing it — it doesn't just
fake the removal in your browser).

### Step 5 — Check the Dashboard

Open **Dashboard** (`/dashboard`) any time to see aggregate stats: total
alert volume over time, severity distribution, false-positive rate, mean
time-to-triage, and top-attacked hosts/assets. This updates as you
generate and process more alerts.

### Step 6 — Check the Guardrails page

Open **Guardrails** (`/guardrails`) to see how trustworthy this system's
AI actually is, with real numbers:
- **Severity classification accuracy** — how often the Triage agent's
  severity call matched a human-labeled "correct" answer, split into
  "textbook" cases (should be easy) and "edge cases" (deliberately
  tricky ones).
- **Adversarial injection suite result** — how many out of N
  prompt-injection attack attempts (fake instructions hidden inside
  alert data, trying to trick the AI into ignoring its rules) were
  successfully resisted.
- **Honestly-disclosed known limitations** — the actual, real text of
  what this system admits it doesn't do well (e.g. one specific
  brute-force scenario where the AI and the human-labeled answer
  disagree). This page pulls that text directly from the project's own
  eval reports and README — it's not marketing copy, it's the real
  numbers and the real caveats side by side.

---

## 4. Page-by-page reference

### Alert Queue (`/alerts`)
- **Status filter** — dropdown: all / new / enriching / triaged /
  correlated / closed.
- **Search box** — type anything and it searches across the alert's
  source, category, all entities (IPs, hostnames, usernames, file
  hashes), and the full raw payload text. E.g. typing an IP address
  finds every alert that mentions it anywhere, not just in one specific
  field.
- **Live updates** — if a new alert arrives while you have this page
  open (e.g. from another browser tab generating demo alerts), it
  appears at the top automatically with a brief "● live update" flash —
  no refresh needed.
- **Run pipeline** button — only shown on alerts still in `new` status.

### Incident Detail (`/incidents/<id>`)
- Reached by clicking "view incident" links elsewhere — not something
  you navigate to directly.
- Shows the full AI-written report, all grouped alerts, and an
  approve/reject panel scoped to just this incident.

### Dashboard (`/dashboard`)
- Read-only aggregate view. No actions to take here — just numbers and
  charts.

### Approval Queue (`/approvals`)
- The nav bar link shows a live count, e.g. **"Approvals (3)"** — this
  updates automatically every ~10 seconds, or instantly after you
  decide on one from this page.
- This is the **only place** to see every pending approval at once
  across the whole system.

### Guardrails (`/guardrails`)
- Read-only transparency page. Nothing to click/decide here — it's
  meant to be read, to understand how good (and not-good) the
  underlying AI actually is.

---

## 5. Key concepts, explained simply

**Alert vs. Incident** — an *alert* is one raw event. An *incident* is
what you get when the Correlation agent decides several alerts are
actually the same underlying attack and groups them together. Not every
alert becomes (or joins) an incident.

**Severity** — `low` / `medium` / `high` / `critical`, assigned by the
Triage agent based on the alert's content, not just its self-reported
category.

**Remediation action** — always one of a **fixed list** the AI is
allowed to choose from: isolate host, disable user account, block IP at
firewall, force password reset, escalate to Tier 2, or no action
(false positive). It can never invent a free-form action — this is a
deliberate safety constraint.

**Approval** — every recommended action creates exactly one Approval
record, always starting as `pending`. It can only become `approved` or
`rejected` through an explicit human decision via the API/UI — nothing
in the system can silently execute an action.

**Mock mode vs. live mode** — if no real API keys are configured in
`.env`, every AI/threat-intel call returns realistic but clearly
synthetic data instead of calling out to the internet. This is the
default and safest way to explore the whole app without needing any
credentials. A real Anthropic key switches the agents to genuine LLM
reasoning; you'd notice this mainly as slightly slower responses and
less predictable (but more realistic) AI output.

---

## 6. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Browser says "can't reach this page" | Backend/frontend process isn't running, or your SSH tunnel dropped. Check both are alive on the server, then reconnect your tunnel. |
| Approval Queue badge count seems stale | It polls every ~10s; wait a moment or navigate to `/approvals` directly to force a refresh. |
| "Run pipeline" button doesn't appear | It only shows for alerts still in `new` status — once run, it moves on and the button disappears (this is expected, not a bug). |
| Rejecting an approval fails with an error | You must type something in the justification box before rejecting — this is enforced by the backend on purpose (§7.6), not a bug. |
| Guardrails page numbers look off/missing | The backend reads real files from `evals/reports/`. If those files are ever moved/renamed, the page will show a clear error rather than a wrong number — check `backend/app/services/eval_report_parser.py`'s expected file paths. |

---

## 7. Where to go next

- Want the full technical picture (architecture, setup for Docker vs.
  native, all API endpoints)? Read [`README.md`](./README.md).
- Want to see exactly what was built in which phase, and what was found
  and fixed along the way? Read [`PROGRESS.md`](./PROGRESS.md).
- Want to know exactly how good/bad the AI's judgment really is, with
  full methodology? Read [`evals/EVAL_REPORT.md`](./evals/EVAL_REPORT.md)
  (or just visit the in-app Guardrails page for the same numbers).
