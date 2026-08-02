"""`--simulate-execution` demo CLI (§7.5, §13.3).

Shows what a remediation action *would* do if executed, for an already
human-APPROVED recommendation — without ever performing any real action.
See `app/agents/recommendation_agent.py::simulate_execution()` for the
structural guarantee (raises if the Approval isn't already APPROVED,
makes no network/subprocess/filesystem/DB calls, always labels its output
`[SIMULATED]` / `simulated: True`).

To get an Approval into the APPROVED state in the first place, use the
real Human Gate endpoint added in Phase 7 — never edit the DB by hand:

    curl -X POST http://localhost:8000/api/v1/approvals/<id>/decide \\
        -H "Content-Type: application/json" \\
        -d '{"decision": "approved", "approved_by": "your_name"}'

This script is intentionally read-only against the DB: it fetches the
Approval row by ID and calls `simulate_execution()`, it never writes
anything.

Usage:
    python scripts/simulate_execution.py --approval-id <id>

Exits non-zero (and prints why) if the approval doesn't exist or isn't
APPROVED yet — this is not a soft warning, it's the same hard guarantee
enforced in `simulate_execution()` itself.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.agents.recommendation_agent import simulate_execution  # noqa: E402
from app.core.db import AsyncSessionLocal  # noqa: E402
from app.models.approval import Approval  # noqa: E402


async def _run(approval_id: str) -> int:
    async with AsyncSessionLocal() as session:
        approval = await session.get(Approval, approval_id)
        if approval is None:
            print(f"No Approval found with id={approval_id!r}.", file=sys.stderr)
            return 1

        try:
            result = simulate_execution(approval)
        except RuntimeError as exc:
            print(f"Refusing to simulate: {exc}", file=sys.stderr)
            return 1

        print(result["message"])
        print(f"simulated={result['simulated']} action={result['action']} "
              f"incident_id={result['incident_id']} approval_id={result['approval_id']}")
        return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval-id", required=True, help="Approval row ID to simulate executing.")
    args = parser.parse_args()
    exit_code = asyncio.run(_run(args.approval_id))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
