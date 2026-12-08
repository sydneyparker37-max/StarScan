"""Jinja environment shared by the web and (Phase 5) PDF report."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi.templating import Jinja2Templates

TEMPLATES_DIR = Path(__file__).parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _dt(value: datetime | None, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    if value is None:
        return "—"
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc)
    return value.strftime(fmt)


def _ts(value, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    """The report payload carries ISO strings, not datetimes: parse and format."""

    if not value:
        return "—"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    return _dt(value, fmt)


templates.env.filters["dt"] = _dt
templates.env.filters["ts"] = _ts
templates.env.filters["sev"] = lambda value: str(getattr(value, "value", value))
