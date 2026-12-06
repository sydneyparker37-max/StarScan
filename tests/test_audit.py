"""Audit log: hash chain plus database-level append-only enforcement."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit import GENESIS_HASH, append_audit, compute_hash, verify_chain


def test_chain_links_and_verifies(session):
    first = append_audit(
        session, actor="alice", action="target_created", object_type="target", object_id="t1"
    )
    second = append_audit(
        session,
        actor="alice",
        action="engagement_activated",
        object_type="engagement",
        object_id="e1",
        detail={"note": "approved by legal"},
    )
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.hash
    assert second.hash != first.hash

    check = verify_chain(session)
    assert check.ok, check.reason
    assert check.rows_checked == 2


def test_detail_key_order_does_not_change_the_hash():
    """Canonical JSON: the same payload hashes the same however it was built."""

    moment = datetime(2026, 1, 1, tzinfo=timezone.utc)
    kwargs = dict(
        prev_hash=GENESIS_HASH, actor="a", action="x", object_type="y", object_id=None, created_at=moment
    )
    first = compute_hash(detail={"b": 1, "a": 2}, **kwargs)
    second = compute_hash(detail={"a": 2, "b": 1}, **kwargs)
    assert first == second


def test_each_row_chains_to_the_previous_one(session):
    a = append_audit(session, actor="a", action="x", object_type="y")
    b = append_audit(session, actor="a", action="x", object_type="y")
    assert a.hash != b.hash
    assert b.prev_hash == a.hash


def test_update_is_rejected_by_the_database(session):
    append_audit(session, actor="mallory", action="target_created", object_type="target")
    with pytest.raises(DBAPIError) as excinfo:
        session.execute(text("UPDATE audit_log SET actor = 'someone else'"))
        session.flush()
    assert "append-only" in str(excinfo.value)
    session.rollback()


def test_delete_is_rejected_by_the_database(session):
    append_audit(session, actor="mallory", action="target_created", object_type="target")
    with pytest.raises(DBAPIError) as excinfo:
        session.execute(text("DELETE FROM audit_log"))
        session.flush()
    assert "append-only" in str(excinfo.value)
    session.rollback()


def test_tampering_is_detected_even_if_a_row_is_spliced_in(session):
    """Inserts are allowed (the log is append-only), so a forged row can be
    added - and then the chain check must fail."""

    append_audit(session, actor="alice", action="scan_enqueued", object_type="scan_run")
    session.execute(
        text(
            """
            INSERT INTO audit_log (actor, action, object_type, object_id, detail, prev_hash, hash, created_at)
            VALUES ('mallory', 'scan_enqueued', 'scan_run', NULL, '{}'::jsonb, :prev, :hash, now())
            """
        ),
        {"prev": "0" * 64, "hash": "f" * 64},
    )
    session.flush()

    check = verify_chain(session)
    assert not check.ok
    assert check.first_bad_id is not None
