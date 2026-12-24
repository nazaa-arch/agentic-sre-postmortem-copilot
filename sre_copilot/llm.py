"""Optional OpenAI-compatible LLM narrative enrichment with 100% offline fallback."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

import httpx

from .analyzer import IncidentAnalysis


@dataclass
class LLMConfig:
    """Configuration for an optional OpenAI-compatible chat completions endpoint."""

    api_key: str
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls) -> Optional["LLMConfig"]:
        api_key = os.getenv("SRE_LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
        if not api_key.strip():
            return None
        return cls(
            api_key=api_key.strip(),
            base_url=(os.getenv("SRE_LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/"),
            model=os.getenv("SRE_LLM_MODEL") or "gpt-4o-mini",
            timeout_seconds=float(os.getenv("SRE_LLM_TIMEOUT", "15.0")),
        )


def enrich_executive_narrative(analysis: IncidentAnalysis, config: Optional[LLMConfig] = None) -> Optional[str]:
    """Generate an optional blameless executive summary via an OpenAI-compatible API.

    Returns None gracefully when offline, unconfigured, or if the remote call fails.
    """
    cfg = config or LLMConfig.from_env()
    if cfg is None or not cfg.api_key:
        return None

    top_causes = "\n".join(
        f"- {rc.code} ({int(rc.confidence * 100)}%): {rc.title} on {', '.join(rc.affected_services)}"
        for rc in analysis.root_causes[:3]
    ) or "- No infrastructure signature matched."

    prompt = (
        "Write a concise, blameless 3-sentence SRE executive summary for the following incident.\n"
        f"Incident ID: {analysis.incident_id}\n"
        f"Severity: {analysis.severity}\n"
        f"Primary Service: {analysis.primary_service}\n"
        f"Affected Services: {', '.join(analysis.affected_services) or 'none'}\n"
        f"Error Events: {analysis.error_events} / {analysis.total_events}\n"
        f"Top Root Causes:\n{top_causes}\n"
        "Focus strictly on system behavior, customer impact, and recovery without blaming individuals."
    )

    try:
        resp = httpx.post(
            f"{cfg.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {cfg.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": cfg.model,
                "temperature": 0.2,
                "max_tokens": 220,
                "messages": [
                    {"role": "system", "content": "You are a principal SRE writing blameless incident postmortems."},
                    {"role": "user", "content": prompt},
                ],
            },
            timeout=cfg.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
        choices = data.get("choices") or []
        if choices:
            content = choices[0].get("message", {}).get("content", "").strip()
            return content or None
    except Exception:
        return None
    return None
