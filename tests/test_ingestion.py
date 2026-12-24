"""Tests for multi-source log & Docker container ingestion and deduplication."""

from __future__ import annotations

from pathlib import Path

from sre_copilot.ingestion import (
    deduplicate_events,
    ingest_logs,
    normalize_signature,
    parse_log_line,
)

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_parse_docker_compose_and_lifecycle_events() -> None:
    ev1 = parse_log_line(
        "fastapi-worker-1 | 2026-12-24T10:00:01Z CRITICAL Worker process killed by SIGKILL (exit code 137)",
        line_number=1,
    )
    assert ev1 is not None
    assert ev1.service == "fastapi-worker-1"
    assert ev1.level == "CRITICAL"
    assert ev1.source_format == "docker_compose"
    assert ev1.timestamp == "2026-12-24T10:00:01Z"

    ev2 = parse_log_line("fastapi-worker-1 exited with code 137", line_number=2, fallback_ts="2026-12-24T10:00:02Z")
    assert ev2 is not None
    assert ev2.service == "fastapi-worker-1"
    assert ev2.level == "CRITICAL"
    assert ev2.metadata["exit_code"] == 137

    ev3 = parse_log_line("Container fastapi-worker-1 Restarting", line_number=3, fallback_ts="2026-12-24T10:00:03Z")
    assert ev3 is not None
    assert ev3.service == "fastapi-worker-1"
    assert ev3.level == "ERROR"


def test_parse_nginx_access_and_error_logs() -> None:
    access_502 = parse_log_line(
        '10.0.0.15 - - [24/Dec/2026:10:00:05 +0000] "POST /api/v1/orders HTTP/1.1" 502 157 "-" "curl/8.4.0"'
    )
    assert access_502 is not None
    assert access_502.source_format == "nginx_access"
    assert access_502.service == "nginx"
    assert access_502.level == "ERROR"
    assert access_502.metadata["status_code"] == 502
    assert access_502.timestamp == "2026-12-24T10:00:05Z"

    access_200 = parse_log_line(
        '10.0.0.15 - - [24/Dec/2026:10:02:20 +0000] "GET /health HTTP/1.1" 200 24 "-" "curl/8.4.0"'
    )
    assert access_200 is not None
    assert access_200.level == "INFO"

    err_line = parse_log_line(
        '2026/12/24 10:00:10 [error] 29#29: *415 upstream timed out (110: Connection timed out) while reading response header from upstream'
    )
    assert err_line is not None
    assert err_line.source_format == "nginx_error"
    assert err_line.level == "ERROR"
    assert err_line.timestamp == "2026-12-24T10:00:10Z"


def test_parse_json_caddy_and_syslog_entries() -> None:
    caddy_line = (
        '{"ts":1798113605,"logger":"caddy","level":"error",'
        '"request":{"method":"GET","uri":"/api/v1/health"},"status":502,'
        '"err":"tls: x509: certificate has expired"}'
    )
    ev_caddy = parse_log_line(caddy_line)
    assert ev_caddy is not None
    assert ev_caddy.source_format == "caddy_json"
    assert ev_caddy.service == "caddy"
    assert ev_caddy.level == "ERROR"
    assert "HTTP 502" in ev_caddy.message

    syslog_rfc3164 = parse_log_line(
        "Dec 24 12:00:01 vps-edge-02 dockerd[912]: write /var/lib/docker/a.log: no space left on device (ENOSPC)",
        default_year=2026,
    )
    assert syslog_rfc3164 is not None
    assert syslog_rfc3164.source_format == "syslog"
    assert syslog_rfc3164.service == "dockerd"
    assert syslog_rfc3164.level == "CRITICAL"
    assert syslog_rfc3164.timestamp == "2026-12-24T12:00:01Z"

    syslog_rfc5424 = parse_log_line(
        "2026-12-24T10:00:00Z vps-prod-01 kernel: [84210.112] Out of memory: Killed process 4812 (uvicorn)"
    )
    assert syslog_rfc5424 is not None
    assert syslog_rfc5424.source_format == "syslog"
    assert syslog_rfc5424.service == "kernel"
    assert syslog_rfc5424.level == "CRITICAL"


def test_signature_normalization_and_burst_deduplication() -> None:
    msg_a = "Order 550e8400-e29b-41d4-a716-446655440000 failed from 10.0.0.15:8080 req=deadbeef99 duration=312ms"
    msg_b = "Order 123e4567-e89b-12d3-a456-426614174000 failed from 10.0.0.99:9090 req=cafebabe11 duration=488ms"
    assert normalize_signature(msg_a) == normalize_signature(msg_b)

    raw_logs = "\n".join(
        [
            f'{{"timestamp":"2026-12-24T10:00:0{i}Z","service":"api","level":"ERROR","message":"sqlite3.OperationalError: database is locked for order {9000 + i}"}}'
            for i in range(5)
        ]
    )
    res = ingest_logs(raw_logs)
    assert res.parsed_lines == 5
    assert len(res.clusters) == 1
    cluster = res.clusters[0]
    assert cluster.count == 5
    assert cluster.service == "api"
    assert cluster.burst_rate_per_min > 0
    assert len(deduplicate_events(res.events)) == 1


def test_ingest_example_files_and_directory() -> None:
    res = ingest_logs(EXAMPLES_DIR / "incident_oom_502_cascade.log")
    assert res.parsed_lines == 11
    assert "docker_compose" in res.source_counts
    assert "syslog" in res.source_counts

    dir_res = ingest_logs(EXAMPLES_DIR)
    assert dir_res.parsed_lines >= 20
