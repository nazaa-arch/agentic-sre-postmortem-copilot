"""Tests for FastAPI REST endpoints and CLI subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sre_copilot.api import create_app
from sre_copilot.cli import main as cli_main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_fastapi_health_analyze_postmortem_and_hitl() -> None:
    client = TestClient(create_app())

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["version"] == "1.0.0"

    raw_logs = (EXAMPLES_DIR / "incident_oom_502_cascade.log").read_text(encoding="utf-8")

    # /api/v1/analyze
    resp = client.post(
        "/api/v1/analyze",
        json={"incident_id": "INC-API-OOM", "raw_logs": raw_logs},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "SEV-1"
    assert data["root_causes"][0]["code"] == "OOM_KILL"

    # /api/v1/postmortem
    pm_resp = client.post(
        "/api/v1/postmortem",
        json={"incident_id": "INC-API-OOM", "raw_logs": raw_logs, "include_alert": True},
    )
    assert pm_resp.status_code == 200
    pm_data = pm_resp.json()
    assert pm_data["status"] == "PENDING_REVIEW"
    assert "Blameless SRE Postmortem" in pm_data["markdown"]
    assert "telegram_markdown" in pm_data["alert_payload"]
    assert "whatsapp_text" in pm_data["alert_payload"]

    # HITL approve
    app_resp = client.post(
        "/api/v1/postmortems/INC-API-OOM/approve",
        json={"reviewer": "oncall-sre", "note": "Approved for publication"},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["status"] == "APPROVED"

    # Unknown postmortem -> 404
    missing = client.post(
        "/api/v1/postmortems/INC-UNKNOWN/reject",
        json={"reviewer": "oncall-sre", "note": "missing"},
    )
    assert missing.status_code == 404


def test_fastapi_watch_once_trigger_and_healthy() -> None:
    client = TestClient(create_app())
    raw_logs = (EXAMPLES_DIR / "incident_sqlite_busy_pool.log").read_text(encoding="utf-8")

    triggered = client.post(
        "/api/v1/watch-once",
        json={"incident_id": "INC-WATCH-1", "raw_logs": raw_logs, "min_severity": "SEV-2"},
    )
    assert triggered.status_code == 200
    body = triggered.json()
    assert body["alert_triggered"] is True
    assert body["alert"]["webhook_json"]["top_root_cause"]["code"] == "SQLITE_BUSY"

    healthy = client.post(
        "/api/v1/watch-once",
        json={
            "incident_id": "INC-WATCH-OK",
            "raw_logs": "api-1 | 2026-12-24T10:00:00Z INFO All checks healthy",
            "min_severity": "SEV-2",
        },
    )
    assert healthy.status_code == 200
    assert healthy.json()["alert_triggered"] is False
    assert healthy.json()["alert"] is None


def test_cli_analyze_postmortem_and_watch_once(capsys, tmp_path: Path) -> None:
    oom_file = str(EXAMPLES_DIR / "incident_oom_502_cascade.log")

    # analyze --format json
    rc = cli_main(["analyze", oom_file, "--incident-id", "INC-CLI-1", "--format", "json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["root_causes"][0]["code"] == "OOM_KILL"

    # postmortem --output + --alert + --approve-by
    out_md = tmp_path / "postmortem.md"
    rc = cli_main(
        [
            "postmortem",
            oom_file,
            "--incident-id",
            "INC-CLI-2",
            "--output",
            str(out_md),
            "--alert",
            "--approve-by",
            "principal-sre",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "TELEGRAM ALERT" in stdout
    assert "WHATSAPP ALERT" in stdout
    assert out_md.exists()
    assert "APPROVED by principal-sre" in out_md.read_text(encoding="utf-8")

    # watch-once --exit-on-alert (triggers exit code 2)
    rc = cli_main(
        [
            "watch-once",
            oom_file,
            "--incident-id",
            "INC-CLI-WATCH",
            "--min-severity",
            "SEV-2",
            "--alert-format",
            "telegram",
            "--exit-on-alert",
        ]
    )
    assert rc == 2
    tg_out = capsys.readouterr().out
    assert "INC-CLI-WATCH" in tg_out

    # watch-once on healthy file -> exit code 0
    healthy_file = tmp_path / "healthy.log"
    healthy_file.write_text("api-1 | 2026-12-24T10:00:00Z INFO Healthy\n", encoding="utf-8")
    rc = cli_main(["watch-once", str(healthy_file), "--exit-on-alert"])
    assert rc == 0
    capsys.readouterr()
