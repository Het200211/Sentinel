"""AuditLogEntry — append-only, hash-chained audit trail (§4). Every entry
stores the SHA-256 hash of the previous entry plus its own content, so any
tampering (edit or deletion) breaks the chain and is detectable by
recomputing hashes forward from the first entry. This is a real SOC/
compliance requirement, not just decoration.

Hash-chaining helpers live here (rather than a separate service module)
since they're tightly coupled to exactly these fields — any change to the
schema must be reflected in `compute_entry_hash`/`verify_chain` together.

IMPORTANT — two properties required for the chain to actually be tamper-evident:

1. Verification walks the chain by following prev_hash -> entry_hash links
   starting from the genesis entry, NOT by trusting the `sequence` column.
   `sequence` is not part of the hash input, so if verification walked in
   sequence-column order, an attacker could swap two entries' `sequence`
   values (without touching any hash field) and evade detection entirely —
   the hash-chain fields would still validate because they weren't touched.
   `verify_chain` below instead reconstructs the true order purely from
   prev_hash/entry_hash links, and only then checks that `sequence` is
   monotonically increasing *along that reconstructed path* — so a
   sequence-only swap is caught as a mismatch between stored sequence and
   actual chain position.
2. The exact timestamp string used at hash-computation time must be
   reproduced byte-for-byte at verification time, even after a round trip
   through the database. A `datetime` column re-serialized with `str()`
   is NOT safe for this: SQLite's TEXT storage of SQLAlchemy `DateTime`
   values can normalize away timezone info or sub-second precision on
   read-back, so `str(retrieved_datetime) != str(original_datetime)` is a
   real risk. To avoid this, the canonical ISO-8601 string is computed
   once at write time and persisted verbatim in `timestamp_iso` (a plain
   String column) — hashing always reads that stored string back, never
   reformats the separate `timestamp` DateTime column (which exists only
   for convenient time-range queries/display, and is NOT part of the hash).
"""
import hashlib
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON

from app.core.db import Base

GENESIS_HASH = "0" * 64


def compute_entry_hash(prev_hash: str, actor: str, action: str, details: dict, timestamp_iso: str) -> str:
    """Deterministic SHA-256 hash of (prev_hash + entry content). Uses
    sort_keys=True JSON so the hash is stable regardless of dict ordering.
    `timestamp_iso` must be the exact persisted string (see module
    docstring) — never a freshly-formatted datetime.
    """
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "actor": actor,
            "action": action,
            "details": details,
            "timestamp_iso": timestamp_iso,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLogEntry(Base):
    __tablename__ = "audit_log_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    # Convenience ordering for display/queries ONLY — never trusted as the
    # source of truth for chain order during verification (see module
    # docstring point 1). Verification derives real order from hash links.
    sequence: Mapped[int] = mapped_column(nullable=False, unique=True)

    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(256), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default=GENESIS_HASH)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Canonical string hashed into entry_hash — persisted verbatim, never
    # regenerated from `timestamp` at verification time (see module
    # docstring point 2).
    timestamp_iso: Mapped[str] = mapped_column(String(64), nullable=False)

    # Human-friendly / queryable timestamp. NOT part of the hash input.
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


def new_entry(session_entries: list["AuditLogEntry"], actor: str, action: str, details: dict) -> "AuditLogEntry":
    """Builds the next AuditLogEntry given the current in-memory list of
    already-persisted entries (or an empty list for the first entry).
    Caller is responsible for adding/committing it via the DB session —
    kept here so entry construction (sequence + prev_hash + hash
    computation) always happens together, correctly.
    """
    prev = max(session_entries, key=lambda e: e.sequence) if session_entries else None
    prev_hash = prev.entry_hash if prev else GENESIS_HASH
    next_sequence = (prev.sequence + 1) if prev else 0

    now = datetime.now(timezone.utc)
    timestamp_iso = now.isoformat()
    entry_hash = compute_entry_hash(prev_hash, actor, action, details, timestamp_iso)

    return AuditLogEntry(
        # Assigned explicitly rather than relying on the column `default=`,
        # which only fires at flush/INSERT time — entries built here are
        # plain Python objects that may never touch a session (e.g. in
        # unit tests), so `id` must never be left None.
        id=str(uuid.uuid4()),
        sequence=next_sequence,
        actor=actor,
        action=action,
        details=details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        timestamp_iso=timestamp_iso,
        timestamp=now,
    )


def verify_chain(entries: list["AuditLogEntry"]) -> tuple[bool, list[str]]:
    """Verifies tamper-evidence of the full audit log by walking hash
    links from genesis forward — deliberately NOT by sorting on
    `sequence` (see module docstring point 1: sequence is not part of the
    hash input, so trusting it for traversal order would let an attacker
    swap two entries' sequence values undetected).

    Returns (is_valid, issues) where issues is a human-readable list of
    every problem found (empty if the chain is fully intact).
    """
    issues: list[str] = []

    if not entries:
        return True, issues

    # Index by entry_hash for O(1) "find my child" lookups, and detect
    # duplicate entry_hash values (which would itself be suspicious).
    by_entry_hash: dict[str, AuditLogEntry] = {}
    for e in entries:
        if e.entry_hash in by_entry_hash:
            issues.append(f"Duplicate entry_hash detected: {e.entry_hash} (entries {by_entry_hash[e.entry_hash].id} and {e.id})")
        by_entry_hash[e.entry_hash] = e

    # Map prev_hash -> children claiming that parent, to find genesis and walk forward.
    children_by_prev_hash: dict[str, list[AuditLogEntry]] = {}
    for e in entries:
        children_by_prev_hash.setdefault(e.prev_hash, []).append(e)

    genesis_candidates = children_by_prev_hash.get(GENESIS_HASH, [])
    if len(genesis_candidates) == 0:
        issues.append("No genesis entry found (no entry has prev_hash == GENESIS_HASH)")
        return False, issues
    if len(genesis_candidates) > 1:
        issues.append(
            f"Multiple genesis entries found ({len(genesis_candidates)}) — chain has branched at the root"
        )

    visited: set[str] = set()
    current = genesis_candidates[0]
    expected_sequence = current.sequence  # first entry's sequence sets the baseline
    is_valid = True

    while current is not None:
        if current.id in visited:
            issues.append(f"Cycle detected at entry {current.id} — chain does not terminate")
            is_valid = False
            break
        visited.add(current.id)

        recomputed = compute_entry_hash(
            current.prev_hash, current.actor, current.action, current.details, current.timestamp_iso
        )
        if recomputed != current.entry_hash:
            issues.append(
                f"Hash mismatch at entry {current.id} (sequence={current.sequence}): "
                f"stored entry_hash={current.entry_hash}, recomputed={recomputed}"
            )
            is_valid = False

        if current.sequence != expected_sequence:
            issues.append(
                f"Sequence mismatch at entry {current.id}: expected sequence {expected_sequence} "
                f"based on hash-chain position, but stored sequence is {current.sequence} "
                f"(possible sequence-swap tampering — sequence is not part of the hash)"
            )
            is_valid = False
        expected_sequence += 1

        next_candidates = children_by_prev_hash.get(current.entry_hash, [])
        if len(next_candidates) > 1:
            issues.append(
                f"Chain forks after entry {current.id} — {len(next_candidates)} entries claim it as prev_hash"
            )
            is_valid = False
        current = next_candidates[0] if next_candidates else None

    if len(visited) != len(entries):
        orphaned = [e.id for e in entries if e.id not in visited]
        issues.append(f"{len(orphaned)} entries are orphaned / not reachable from genesis: {orphaned}")
        is_valid = False

    return is_valid, issues
