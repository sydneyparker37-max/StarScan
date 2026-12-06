"""Append-only audit log with a hash chain (design doc 4.4).

Each row stores the hash of the previous row plus a hash of its own contents, so
a deletion or an edit in the middle of the chain is detectable by
:func:`verify_chain`. Splicing is additionally made impossible to do *accidentally* by
database triggers that reject UPDATE and DELETE on the table.

Appends take a Postgres advisory lock for the transaction: the chain is a total
order, and two concurrent appends would otherwise both read the same previous
hash.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS_HASH = "0" * 64

# Arbitrary, stable lock key for the audit chain.
_CHAIN_LOCK_KEY = 741_993_001


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(
    *,
    prev_hash: str,
    actor: str,
    action: str,
    object_type: str,
    object_id: str | None,
    detail: dict[str, Any],
    created_at: datetime,
) -> str:
    material = _canonical(
        {
            "prev_hash": prev_hash,
            "actor": actor,
            "action": action,
            "object_type": object_type,
            "object_id": object_id,
            "detail": detail,
            "created_at": created_at.isoformat(),
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_audit(
    session: Session,
    *,
    actor: str,
    action: str,
    object_type: str,
    object_id: str | None = None,
    detail: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> AuditLog:
    """Append one row. Caller owns the transaction."""

    created_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    # Serialise chain appends for the life of the transaction.
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _CHAIN_LOCK_KEY})

    prev = session.execute(
        select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none() or GENESIS_HASH

    payload = detail or {}
    row = AuditLog(
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id is not None else None,
        detail=payload,
        prev_hash=prev,
        created_at=created_at,
    )
    row.hash = compute_hash(
        prev_hash=prev,
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=row.object_id,
        detail=payload,
        created_at=created_at,
    )
    session.add(row)
    session.flush()
    return row


@dataclass(frozen=True)
class ChainCheck:
    ok: bool
    rows_checked: int
    first_bad_id: int | None = None
    reason: str | None = None


def verify_chain(session: Session) -> ChainCheck:
    rows = session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return ChainCheck(False, len(rows), row.id, "prev_hash does not match the previous row")
        recomputed = compute_hash(
            prev_hash=row.prev_hash,
            actor=row.actor,
            action=row.action,
            object_type=row.object_type,
            object_id=row.object_id,
            detail=row.detail or {},
            created_at=row.created_at,
        )
        if recomputed != row.hash:
            return ChainCheck(False, len(rows), row.id, "row contents do not match its hash")
        expected_prev = row.hash
    return ChainCheck(True, len(rows))
