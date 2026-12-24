"""Tests for root-cause correlation, MTTD/MTTR math, blameless postmortems, and alert payloads."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from sre_copilot.analyzer import analyze_incident, format_dual_tz, format_duration
from sre_copilot.llm import LLMConfig, enrich_executive_narrative
from sre_copilot.postmortem import (
    PostmortemStatus,
    approve_postmortem,
    build_alert_payload,
    generate_postmortem,
)

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_oomkill_502_cascade_correlation_and_mttd_mttr() -> None:
    analysis = analyze_incident(
        EXAMPLES_DIR / "incident_oom_502_cascade.log",
        incident_id="INC-OOM-502",
    )
    assert analysis.severity == "SEV-1"
    assert analysis.metrics_summary.status == "RESOLVED"

    # OOM_KILL should be ranked #1 primary root cause ahead of downstream 502/504 cascade
    assert len(analysis.root_causes) >= 2
    top = analysis.root_causes[0]
    assert top.code == "OOM_KILL"
    assert top.category == "primary_root_cause"
    assert top.confidence >= 0.9
    assert len(top.evidence) >= 1
    assert any("UPSTREAM_5XX_CASCADE" in lnk for lnk in top.causal_links)

    cascade = next(rc for rc in analysis.root_causes if rc.code == "UPSTREAM_5XX_CASCADE")
    assert cascade.category == "contributing_cascade"
    assert any("OOM_KILL" in lnk for lnk in cascade.causal_links)

    # MTTD / MTTR math: start 10:00:00Z, detected 10:00:00Z (CRITICAL kernel OOM), recovered 10:02:15Z -> MTTR = 135s
    assert analysis.metrics_summary.incident_start_utc == "2026-12-24T10:00:00Z"
    assert analysis.metrics_summary.mttd_seconds == 0.0
    assert analysis.metrics_summary.mttr_seconds == 135.0
    assert "17:00:00 WIB" in (analysis.metrics_summary.incident_start_wib or "")
    assert "10:00:00 UTC" in (analysis.metrics_summary.incident_start_wib or "")


def test_explicit_mttd_mttr_overrides_and_dual_tz() -> None:
    analysis = analyze_incident(
        EXAMPLES_DIR / "incident_sqlite_busy_pool.log",
        incident_id="INC-SQLITE-01",
        detected_at="2026-12-24T11:10:45Z",
        recovered_at="2026-12-24T11:15:00Z",
    )
    assert analysis.metrics_summary.mttd_seconds == 45.0
    assert analysis.metrics_summary.mttr_seconds == 300.0
    assert format_duration(300.0) == "5m 0s"
    assert format_dual_tz("2026-12-24T11:10:00Z") == "2026-12-24 18:10:00 WIB (2026-12-24 11:10:00 UTC)"

    codes = [rc.code for rc in analysis.root_causes]
    assert "SQLITE_BUSY" in codes
    assert "CONNECTION_POOL_EXHAUSTION" in codes
    assert "UPSTREAM_5XX_CASCADE" in codes
    assert analysis.root_causes[0].code == "SQLITE_BUSY"


def test_disk_full_tls_expiry_and_crash_loop_detection() -> None:
    analysis = analyze_incident(
        EXAMPLES_DIR / "incident_disk_tls.log",
        incident_id="INC-DISK-TLS",
    )
    codes = {rc.code for rc in analysis.root_causes}
    assert "DISK_FULL" in codes
    assert "TLS_CERT_EXPIRY" in codes
    assert "CRASH_LOOP_RESTART" in codes
    assert analysis.severity == "SEV-1"
    assert analysis.metrics_summary.status == "ONGOING"
    assert analysis.metrics_summary.mttr_seconds is None


def test_blameless_postmortem_markdown_json_and_alert_payload() -> None:
    analysis = analyze_incident(
        EXAMPLES_DIR / "incident_oom_502_cascade.log",
        incident_id="INC-PM-2026",
    )
    draft = generate_postmortem(analysis)
    assert draft.status == PostmortemStatus.PENDING_REVIEW
    assert "# Blameless SRE Postmortem: INC-PM-2026" in draft.markdown
    assert "## 1. Executive Summary" in draft.markdown
    assert "## 2. Impact & Detection / Recovery Metrics" in draft.markdown
    assert "## 3. Correlated Timeline (Asia/Jakarta WIB & UTC)" in draft.markdown
    assert "## 4. Root Cause & Contributing Factors" in draft.markdown
    assert "## 5. 5-Whys Analysis" in draft.markdown
    assert "## 6. Action Items (Pending Human Confirmation)" in draft.markdown
    assert "## 7. Docker / VPS Diagnostic & Remediation Runbook" in draft.markdown
    assert "WIB" in draft.markdown and "UTC" in draft.markdown
    assert "MTTD" in draft.markdown and "MTTR" in draft.markdown

    # Structured JSON sections
    assert len(draft.structured["five_whys"]) == 5
    assert len(draft.structured["action_items"]) >= 3
    assert draft.structured["action_items"][0]["priority"] == "P0"
    assert draft.structured["action_items"][0]["sla"]

    # Omnichannel Telegram & WhatsApp alert payload
    alert = draft.alert_payload or build_alert_payload(analysis)
    assert "INC-PM-2026" in alert.telegram_markdown
    assert "WIB" in alert.telegram_markdown
    assert "SEV-1" in alert.whatsapp_text
    assert alert.webhook_json["top_root_cause"]["code"] == "OOM_KILL"

    # HITL approval transition
    approved = approve_postmortem(draft, reviewer="sre-lead", note="Verified against dmesg")
    assert approved.status == PostmortemStatus.APPROVED
    assert "APPROVED by sre-lead" in approved.markdown


def test_healthy_logs_produce_ok_status() -> None:
    logs = (
        "api-1 | 2026-12-24T10:00:00Z INFO Server started on port 8000\n"
        'nginx-1 | 10.0.0.1 - - [24/Dec/2026:10:00:05 +0000] "GET /health HTTP/1.1" 200 12 "-" "kube-probe"\n'
    )
    analysis = analyze_incident(logs, incident_id="INC-HEALTHY")
    assert analysis.severity == "OK"
    assert analysis.error_events == 0
    assert analysis.metrics_summary.status == "HEALTHY"
    assert analysis.root_causes == []


def test_llm_enrichment_offline_and_mocked() -> None:
    analysis = analyze_incident(EXAMPLES_DIR / "incident_oom_502_cascade.log", incident_id="INC-LLM")
    # Offline when no API key is configured
    assert enrich_executive_narrative(analysis, config=LLMConfig(api_key="")) is None

    # Mocked OpenAI-compatible response
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {
        "choices": [{"message": {"content": "Blameless LLM summary: OOMKill triggered upstream 502s."}}]
    }
    with patch("sre_copilot.llm.httpx.post", return_value=mock_resp):
        text = enrich_executive_narrative(analysis, config=LLMConfig(api_key="sk-test-key"))
        assert text is not None
        assert "Blameless LLM summary" in text
