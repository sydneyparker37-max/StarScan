"""FastAPI dependencies: sessions, the operator token, verification transports."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any, Iterator

from fastapi import Header, HTTPException, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal


def get_session() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def require_operator(
    x_operator_token: str | None = Header(default=None, alias="X-Operator-Token"),
) -> str:
    """Every mutating request needs the operator token.

    If the token is not configured the write surface is closed rather than open:
    an audit log that names no actor is not an audit log.
    """

    settings = get_settings()
    if not settings.writes_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "WRITES_DISABLED",
                "message": "OPERATOR_API_TOKEN is not set; write endpoints are disabled",
            },
        )
    if not x_operator_token or not hmac.compare_digest(
        x_operator_token, settings.operator_api_token
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_OPERATOR_TOKEN", "message": "Missing or invalid X-Operator-Token"},
        )
    return "operator"


@dataclass(frozen=True)
class VerificationTransport:
    resolver: Any | None = None
    client: Any | None = None


def get_verification_transport() -> VerificationTransport:
    """Real DNS and HTTPS by default; overridden in tests and demos."""

    return VerificationTransport()
