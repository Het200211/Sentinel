"""Tests for the audit log hash-chaining logic (§4).

Covers two integrity properties explicitly (raised in code review):

1. Verification must reconstruct chain order from prev_hash/entry_hash
   links, not from the `sequence` column — otherwise swapping two entries'
   `sequence` values (without touching any hash field) would evade
   detection, since `sequence` isn't part of the hash input.
2. The exact timestamp string hashed at write time must be reproduced
   byte-for-byte at verification time, even after a real round trip
   through the database (SQLite can normalize `DateTime` column
   representations on read-back, which would break naive `str(datetime)`
   comparisons).
"""
import pytest

from app.models.audit_log import GENESIS_HASH, compute_entry_hash, new_entry, verify_chain


def test_hash_is_deterministic():
    h1 = compute_entry_hash(GENESIS_HASH, "system", "test_action", {"a": 1}, "2026-07-08T00:00:00+00:00")
    h2 = compute_entry_hash(GENESIS_HASH, "system", "test_action", {"a": 1}, "2026-07-08T00:00:00+00:00")
    assert h1 == h2
    assert len(h1) == 64  # sha256 hex digest


def test_valid_chain_verifies():
    entries: list = []
    entries.append(new_entry(entries, "system", "ingest_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "a1", "severity": "high"}))
    entries.append(new_entry(entries, "human:analyst1", "approve_action", {"action": "isolate_host"}))

    is_valid, issues = verify_chain(entries)
    assert is_valid, issues
    assert issues == []


def test_editing_an_entry_content_breaks_chain():
    """Tampering with a past entry's `details` (without recomputing hashes)
    must be caught — the classic hash-chain tamper scenario."""
    entries: list = []
    entries.append(new_entry(entries, "system", "ingest_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "a1"}))

    entries[0].details = {"alert_id": "a1-TAMPERED"}  # edited after the fact, hash NOT recomputed

    is_valid, issues = verify_chain(entries)
    assert not is_valid
    assert any("Hash mismatch" in i for i in issues)


def test_sequence_only_swap_is_detected_without_touching_hash_fields():
    """The specific attack raised in review: swap two entries' `sequence`
    values while leaving every hash-chain field (prev_hash/entry_hash/
    actor/action/details/timestamp_iso) untouched. Since verification
    reconstructs order from hash links (not `sequence`), this must still
    be caught as a sequence/position mismatch."""
    entries: list = []
    entries.append(new_entry(entries, "system", "ingest_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "human:analyst1", "approve_action", {"action": "isolate_host"}))

    # Sanity: valid before tampering.
    is_valid, issues = verify_chain(entries)
    assert is_valid, issues

    # Swap sequence values of entries[1] and entries[2] ONLY — hash chain
    # links (prev_hash/entry_hash) are untouched, so a naive "sort by
    # sequence then check hash links" verifier would still pass this.
    entries[1].sequence, entries[2].sequence = entries[2].sequence, entries[1].sequence

    is_valid, issues = verify_chain(entries)
    assert not is_valid
    assert any("Sequence mismatch" in i for i in issues)


def test_reordering_entries_list_input_does_not_matter():
    """verify_chain must not depend on the order entries are passed in —
    it derives order from the hash links itself."""
    entries: list = []
    entries.append(new_entry(entries, "system", "ingest_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "a1"}))
    entries.append(new_entry(entries, "human:analyst1", "approve_action", {"action": "isolate_host"}))

    shuffled = [entries[2], entries[0], entries[1]]
    is_valid, issues = verify_chain(shuffled)
    assert is_valid, issues


@pytest.mark.asyncio
async def test_chain_survives_real_database_round_trip(isolated_db_sessionmaker):
    """Writes entries through a real async SQLAlchemy session into SQLite,
    re-fetches them fresh (forcing the DateTime column through SQLite's
    TEXT storage and back), and confirms verify_chain still passes using
    the persisted `timestamp_iso` string — proving the hash is not broken
    by DB round-tripping."""
    from sqlalchemy import select

    from app.models.audit_log import AuditLogEntry

    async with isolated_db_sessionmaker() as session:
        entries: list = []
        e1 = new_entry(entries, "system", "ingest_alert", {"alert_id": "roundtrip-1"})
        session.add(e1)
        entries.append(e1)
        e2 = new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "roundtrip-1"})
        session.add(e2)
        entries.append(e2)
        await session.commit()

    # Fresh session/query -- forces a real read back from SQLite storage,
    # not just returning the same in-memory Python objects.
    async with isolated_db_sessionmaker() as session:
        result = await session.execute(select(AuditLogEntry))
        fetched = result.scalars().all()

    assert len(fetched) == 2
    is_valid, issues = verify_chain(fetched)
    assert is_valid, issues


@pytest.mark.asyncio
async def test_sequence_swap_detected_after_real_database_round_trip(isolated_db_sessionmaker):
    """Same swap attack as test_sequence_only_swap_is_detected..., but
    performed against rows that have actually round-tripped through
    SQLite, confirming detection isn't an artifact of in-memory Python
    object identity."""
    from sqlalchemy import select

    from app.models.audit_log import AuditLogEntry

    async with isolated_db_sessionmaker() as session:
        entries: list = []
        e1 = new_entry(entries, "system", "ingest_alert", {"alert_id": "swap-2"})
        session.add(e1)
        entries.append(e1)
        e2 = new_entry(entries, "agent:triage", "triage_alert", {"alert_id": "swap-2"})
        session.add(e2)
        entries.append(e2)
        await session.commit()

    async with isolated_db_sessionmaker() as session:
        result = await session.execute(select(AuditLogEntry))
        fetched = result.scalars().all()
        # Tamper: swap sequence values directly in the DB, touching
        # nothing else. Swapping via a temporary out-of-range value avoids
        # a transient UNIQUE collision (SQLite checks the constraint
        # immediately, not deferred, so writing both final values in one
        # flush would momentarily collide).
        seqs = [row.sequence for row in fetched]
        fetched[0].sequence = -1
        await session.flush()
        fetched[1].sequence = seqs[0]
        await session.flush()
        fetched[0].sequence = seqs[1]
        await session.commit()

    async with isolated_db_sessionmaker() as session:
        result = await session.execute(select(AuditLogEntry))
        refetched = result.scalars().all()

    is_valid, issues = verify_chain(refetched)
    assert not is_valid
    assert any("Sequence mismatch" in i for i in issues)
