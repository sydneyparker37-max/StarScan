"""FastAPI app: JSON API plus the server-rendered report pages.

Templates are the same ones Phase 5 will hand to WeasyPrint; there is no SPA
(design doc 2.2).
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, select

from app import __version__
from app.api import router as api_router
from app.audit import verify_chain
from app.config import get_settings
from app.deps import get_session
from app.enums import SEVERITY_ORDER, Severity
from app.killswitch import read_kill_switch
from app.models import Asset, AuditLog, Engagement, EngagementTarget, Finding, ScanJob, ScanRun, Target
from app.pipeline import run_findings
from app.report import build_report
from app.scope import load_scope
from app.templating import templates

logging.basicConfig(
    level=getattr(logging, get_settings().log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = FastAPI(title="StarScan", version=__version__)
app.include_router(api_router, prefix="/api")

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _session():
    yield from get_session()


@app.get("/", response_class=HTMLResponse)
def index(request: Request, session=Depends(get_session)):
    settings = get_settings()
    counts = dict(
        session.execute(
            select(Finding.severity_effective, func.count()).group_by(Finding.severity_effective)
        ).all()
    )
    by_severity = {sev: int(counts.get(sev, 0)) for sev in Severity}

    engagements = session.execute(
        select(Engagement).order_by(Engagement.created_at.desc()).limit(20)
    ).scalars().all()
    targets = session.execute(
        select(Target).order_by(Target.created_at.desc()).limit(20)
    ).scalars().all()
    runs = session.execute(
        select(ScanRun).order_by(ScanRun.created_at.desc()).limit(10)
    ).scalars().all()
    findings = session.execute(
        select(Finding, Asset)
        .join(Asset, Asset.id == Finding.asset_id)
        .order_by(Finding.last_seen.desc())
        .limit(25)
    ).all()
    findings = sorted(
        findings, key=lambda row: (SEVERITY_RANK.get(row[0].severity_effective.value, 9), -row[0].last_seen.timestamp())
    )
    switch = read_kill_switch(session)

    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "app_version": __version__,
            "execution_mode": settings.execution_mode,
            "writes_enabled": settings.writes_enabled,
            "by_severity": by_severity,
            "engagements": engagements,
            "targets": targets,
            "runs": runs,
            "findings": findings,
            "kill_switch": switch,
        },
    )


@app.get("/engagements/{engagement_id}", response_class=HTMLResponse)
def engagement_page(engagement_id: uuid.UUID, request: Request, session=Depends(get_session)):
    engagement = session.get(Engagement, engagement_id)
    if engagement is None:
        return HTMLResponse("<h1>Engagement not found</h1>", status_code=404)
    scope = load_scope(session, engagement.id)
    targets = session.execute(
        select(Target)
        .join(EngagementTarget, EngagementTarget.target_id == Target.id)
        .where(EngagementTarget.engagement_id == engagement.id)
    ).scalars().all()
    runs = session.execute(
        select(ScanRun)
        .where(ScanRun.engagement_id == engagement.id)
        .order_by(ScanRun.created_at.desc())
    ).scalars().all()
    findings = session.execute(
        select(Finding, Asset)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.engagement_id == engagement.id)
        .order_by(Finding.last_seen.desc())
    ).all()
    findings = sorted(
        findings, key=lambda row: SEVERITY_RANK.get(row[0].severity_effective.value, 9)
    )
    return templates.TemplateResponse(
        request,
        "engagement.html",
        {
            "engagement": engagement,
            "scope": scope,
            "targets": targets,
            "runs": runs,
            "findings": findings,
        },
    )


@app.get("/runs/{run_id}", response_class=HTMLResponse)
def run_page(run_id: uuid.UUID, request: Request, session=Depends(get_session)):
    run = session.get(ScanRun, run_id)
    if run is None:
        return HTMLResponse("<h1>Run not found</h1>", status_code=404)
    jobs = session.execute(
        select(ScanJob).where(ScanJob.run_id == run.id).order_by(ScanJob.enqueued_at)
    ).scalars().all()
    result = run_findings(session, run)
    engagement = session.get(Engagement, run.engagement_id)
    # Coverage, stated plainly: an unqualified "nothing found" is a liability.
    coverage = {
        "jobs": len(jobs),
        "succeeded": sum(1 for j in jobs if j.state.value == "succeeded"),
        "failed": sum(1 for j in jobs if j.state.value == "failed"),
        "blocked": sum(1 for j in jobs if j.state.value == "blocked"),
        "queued": sum(1 for j in jobs if j.state.value in ("queued", "running")),
    }
    return templates.TemplateResponse(
        request,
        "run.html",
        {
            "run": run,
            "jobs": jobs,
            "findings": result.observed,
            "fixed": result.fixed,
            "delta": result.counts,
            "baseline_run_id": result.baseline_run_id,
            "engagement": engagement,
            "coverage": coverage,
        },
    )


@app.get("/runs/{run_id}/report", response_class=HTMLResponse)
def run_report_page(run_id: uuid.UUID, request: Request, session=Depends(get_session)):
    """The client-facing deliverable: coverage first, findings second."""

    run = session.get(ScanRun, run_id)
    if run is None:
        return HTMLResponse("<h1>Run not found</h1>", status_code=404)
    return templates.TemplateResponse(
        request, "report.html", {"report": build_report(session, run)}
    )


@app.get("/findings/{finding_id}", response_class=HTMLResponse)
def finding_page(finding_id: uuid.UUID, request: Request, session=Depends(get_session)):
    finding = session.get(Finding, finding_id)
    if finding is None:
        return HTMLResponse("<h1>Finding not found</h1>", status_code=404)
    asset = session.get(Asset, finding.asset_id)
    run = session.get(ScanRun, finding.run_id) if finding.run_id else None
    return templates.TemplateResponse(
        request, "finding.html", {"finding": finding, "asset": asset, "run": run}
    )


@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, session=Depends(get_session)):
    rows = session.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(200)
    ).scalars().all()
    chain = verify_chain(session)
    return templates.TemplateResponse(
        request, "audit.html", {"entries": rows, "chain": chain}
    )


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
