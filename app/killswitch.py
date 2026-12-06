"""Global kill switch (design doc 4.5).

DB-backed rather than in-memory so the web tier and every worker agree, and so
engaging it is itself an audited action.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models import SystemFlag

KILL_SWITCH_KEY = "kill_switch"


@dataclass(frozen=True)
class KillSwitchState:
    engaged: bool
    reason: str | None = None
    by: str | None = None
    at: datetime | None = None


def read_kill_switch(session: Session) -> KillSwitchState:
    flag = session.get(SystemFlag, KILL_SWITCH_KEY)
    if flag is None:
        return KillSwitchState(engaged=False)
    value = flag.value or {}
    engaged_at = value.get("at")
    return KillSwitchState(
        engaged=bool(value.get("engaged", False)),
        reason=value.get("reason"),
        by=value.get("by"),
        at=datetime.fromisoformat(engaged_at) if engaged_at else None,
    )


def set_kill_switch(
    session: Session, *, engaged: bool, actor: str, reason: str | None = None
) -> KillSwitchState:
    flag = session.get(SystemFlag, KILL_SWITCH_KEY)
    payload = {
        "engaged": engaged,
        "reason": reason,
        "by": actor,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    if flag is None:
        flag = SystemFlag(key=KILL_SWITCH_KEY, value=payload, updated_by=actor)
        session.add(flag)
    else:
        flag.value = payload
        flag.updated_by = actor
        flag.updated_at = datetime.now(timezone.utc)
    session.flush()
    return read_kill_switch(session)
