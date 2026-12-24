"""FastAPI REST API for automated SRE log triage, postmortems, and watch-once alerts."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .analyzer import analyze_incident
from .llm import LLMConfig
from .postmortem import (
    PostmortemDraft,
    approve_postmortem,
    build_alert_payload,
    generate_postmortem,
    reject_postmortem,
)

VERSION = "1.0.0"

_POSTMORTEM_STORE: Dict[str, PostmortemDraft] = {}

_SEVERITY_ORDER = {"OK": 0, "SEV-3": 1, "SEV-2": 2, "SEV-1": 3}


class AnalyzeRequest(BaseModel):
    incident_id: str = Field(default="INC-API-001", description="Unique incident identifier")
    raw_logs: Optional[str] = Field(default=None, description="Raw multi-line log text (Docker, Nginx, JSON, syslog)")
    logs: Optional[List[Dict[str, Any]]] = Field(default=None, description="Structured log entries")
    metrics: List[Dict[str, Any]] = Field(default_factory=list, description="Optional time-series metric points")
    detected_at: Optional[str] = Field(default=None, description="Optional explicit detection timestamp (ISO-8601)")
    recovered_at: Optional[str] = Field(default=None, description="Optional explicit recovery timestamp (ISO-8601)")
    default_service: str = Field(default="app", description="Fallback service name for untagged log lines")


class PostmortemRequest(AnalyzeRequest):
    include_alert: bool = Field(default=True, description="Include compact Telegram/WhatsApp alert payload")
    enrich_with_llm: bool = Field(default=False, description="Optionally enrich executive summary via OpenAI-compatible API")
    reviewer: Optional[str] = Field(default=None, description="Optional reviewer ID for immediate HITL approval")


class WatchOnceRequest(AnalyzeRequest):
    min_severity: str = Field(default="SEV-2", description="Minimum severity to trigger an alert (SEV-1, SEV-2, SEV-3)")


class ReviewDecisionRequest(BaseModel):
    reviewer: str = Field(..., min_length=1, description="Human reviewer identifier")
    note: str = Field(default="LGTM", description="Approval note or rejection reason")


def _extract_source(req: AnalyzeRequest) -> Any:
    if req.raw_logs is not None and req.raw_logs.strip():
        return req.raw_logs
    if req.logs is not None:
        return req.logs
    raise HTTPException(status_code=422, detail="Provide either 'raw_logs' (string) or 'logs' (list of objects).")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Agentic SRE Postmortem Copilot API",
        version=VERSION,
        description="Automated Docker/VPS log monitoring, root-cause triage, and blameless SRE postmortem API.",
    )

    @app.get("/health")
    def health() -> Dict[str, Any]:
        llm_configured = LLMConfig.from_env() is not None
        return {
            "status": "ok",
            "version": VERSION,
            "mode": "hybrid-llm" if llm_configured else "offline-deterministic",
        }

    @app.post("/api/v1/analyze")
    def api_analyze(req: AnalyzeRequest) -> Dict[str, Any]:
        source = _extract_source(req)
        analysis = analyze_incident(
            source=source,
            incident_id=req.incident_id,
            metrics=req.metrics,
            detected_at=req.detected_at,
            recovered_at=req.recovered_at,
            default_service=req.default_service,
        )
        return analysis.to_dict()

    @app.post("/api/v1/postmortem")
    def api_postmortem(req: PostmortemRequest) -> Dict[str, Any]:
        source = _extract_source(req)
        analysis = analyze_incident(
            source=source,
            incident_id=req.incident_id,
            metrics=req.metrics,
            detected_at=req.detected_at,
            recovered_at=req.recovered_at,
            default_service=req.default_service,
        )
        draft = generate_postmortem(analysis, enrich_with_llm=req.enrich_with_llm)
        if req.reviewer and req.reviewer.strip():
            approve_postmortem(draft, reviewer=req.reviewer)
        _POSTMORTEM_STORE[draft.incident_id] = draft

        payload = draft.to_dict()
        if not req.include_alert:
            payload.pop("alert_payload", None)
        return payload

    @app.post("/api/v1/postmortems/{incident_id}/approve")
    def api_approve(incident_id: str, body: ReviewDecisionRequest) -> Dict[str, Any]:
        draft = _POSTMORTEM_STORE.get(incident_id)
        if draft is None:
            raise HTTPException(status_code=404, detail=f"Postmortem '{incident_id}' not found.")
        try:
            approved = approve_postmortem(draft, reviewer=body.reviewer, note=body.note)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return approved.to_dict()

    @app.post("/api/v1/postmortems/{incident_id}/reject")
    def api_reject(incident_id: str, body: ReviewDecisionRequest) -> Dict[str, Any]:
        draft = _POSTMORTEM_STORE.get(incident_id)
        if draft is None:
            raise HTTPException(status_code=404, detail=f"Postmortem '{incident_id}' not found.")
        try:
            rejected = reject_postmortem(draft, reviewer=body.reviewer, reason=body.note)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return rejected.to_dict()

    @app.post("/api/v1/watch-once")
    def api_watch_once(req: WatchOnceRequest) -> Dict[str, Any]:
        source = _extract_source(req)
        analysis = analyze_incident(
            source=source,
            incident_id=req.incident_id,
            metrics=req.metrics,
            detected_at=req.detected_at,
            recovered_at=req.recovered_at,
            default_service=req.default_service,
        )
        threshold = _SEVERITY_ORDER.get(req.min_severity.upper(), 2)
        current = _SEVERITY_ORDER.get(analysis.severity, 0)
        triggered = current >= threshold
        alert = build_alert_payload(analysis).to_dict() if triggered else None
        return {
            "alert_triggered": triggered,
            "severity": analysis.severity,
            "min_severity": req.min_severity.upper(),
            "error_events": analysis.error_events,
            "primary_service": analysis.primary_service,
            "alert": alert,
        }

    return app


app = create_app()
