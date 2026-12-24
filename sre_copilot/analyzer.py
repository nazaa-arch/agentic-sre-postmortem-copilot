"""Automated Anomaly & Root-Cause Triage Engine for Docker/VPS incidents.

Detects and correlates:
- OOMKill (`exit code 137`, kernel `Out of memory: Killed process`, `OOMKilled`)
- SQLite contention (`database is locked`, `SQLITE_BUSY`)
- Upstream 502/504/503 & timeout cascades
- Connection pool exhaustion (`QueuePool`, `too many clients`, `max_connections`)
- Disk full (`ENOSPC`, `No space left on device`)
- TLS/certificate expiry (`certificate has expired`, `x509`, `SSL_ERROR_EXPIRED_CERT_ALERT`)
- Crash-loop restarts (`Restarting`, `CrashLoopBackOff`, repeated non-zero exits)
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]
    ZoneInfoNotFoundError = Exception  # type: ignore[assignment,misc]

from .ingestion import (
    IngestionResult,
    LogCluster,
    LogEvent,
    format_utc_iso,
    ingest_logs,
    parse_timestamp,
)
from .triage import MetricAnomaly, detect_metric_anomalies


def _get_wib_tz() -> timezone:
    if ZoneInfo is not None:
        try:
            return ZoneInfo("Asia/Jakarta")  # type: ignore[return-value]
        except ZoneInfoNotFoundError:
            pass
    return timezone(timedelta(hours=7), name="WIB")


WIB_TZ = _get_wib_tz()


def format_dual_tz(ts: Optional[str]) -> str:
    """Format an ISO timestamp in both Asia/Jakarta (WIB) and UTC."""
    if not ts:
        return "N/A"
    dt = parse_timestamp(ts)
    if dt is None:
        return ts
    wib = dt.astimezone(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")
    utc = dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return f"{wib} ({utc})"


def format_duration(seconds: Optional[float]) -> str:
    """Format seconds into human-readable SRE duration (e.g. `2m 15s`, `45s`)."""
    if seconds is None:
        return "Ongoing / Unrecovered"
    total = max(int(round(seconds)), 0)
    hours, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {mins}m {secs}s"
    if mins:
        return f"{mins}m {secs}s"
    return f"{secs}s"


@dataclass
class EvidenceLine:
    """Exact log line backing a root-cause finding."""

    line_number: int
    timestamp: str
    timestamp_wib: str
    service: str
    level: str
    raw_line: str
    matched_pattern: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RootCauseCandidate:
    """Ranked probable root cause or contributing cascade factor."""

    code: str
    title: str
    category: str  # "primary_root_cause" | "contributing_cascade"
    confidence: float
    severity_hint: str
    summary: str
    affected_services: List[str]
    event_count: int
    first_seen: str
    last_seen: str
    evidence: List[EvidenceLine] = field(default_factory=list)
    causal_links: List[str] = field(default_factory=list)
    remediation_commands: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TimelineEntry:
    """Correlated incident timeline entry with WIB + UTC timestamps."""

    timestamp_utc: str
    timestamp_wib: str
    service: str
    category: str  # "LOG_BURST" | "ROOT_CAUSE" | "METRIC_ANOMALY" | "RECOVERY"
    severity: str
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryMetrics:
    """Incident detection & recovery timing metrics (MTTD / MTTR)."""

    incident_start_utc: Optional[str] = None
    incident_start_wib: Optional[str] = None
    detected_at_utc: Optional[str] = None
    detected_at_wib: Optional[str] = None
    recovered_at_utc: Optional[str] = None
    recovered_at_wib: Optional[str] = None
    mttd_seconds: Optional[float] = None
    mttr_seconds: Optional[float] = None
    duration_seconds: Optional[float] = None
    status: str = "ONGOING"  # "RESOLVED" | "ONGOING" | "HEALTHY"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentAnalysis:
    """Comprehensive root-cause triage & anomaly analysis output."""

    incident_id: str
    title: str
    severity: str  # "SEV-1" | "SEV-2" | "SEV-3" | "OK"
    primary_service: str
    affected_services: List[str]
    total_events: int
    error_events: int
    root_causes: List[RootCauseCandidate] = field(default_factory=list)
    clusters: List[LogCluster] = field(default_factory=list)
    metric_anomalies: List[MetricAnomaly] = field(default_factory=list)
    timeline: List[TimelineEntry] = field(default_factory=list)
    metrics_summary: RecoveryMetrics = field(default_factory=RecoveryMetrics)
    source_counts: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "primary_service": self.primary_service,
            "affected_services": self.affected_services,
            "total_events": self.total_events,
            "error_events": self.error_events,
            "root_causes": [rc.to_dict() for rc in self.root_causes],
            "clusters": [c.to_dict() for c in self.clusters],
            "metric_anomalies": [asdict(a) for a in self.metric_anomalies],
            "timeline": [t.to_dict() for t in self.timeline],
            "metrics_summary": self.metrics_summary.to_dict(),
            "source_counts": self.source_counts,
        }


@dataclass(frozen=True)
class _SignatureRule:
    code: str
    title: str
    base_confidence: float
    severity_hint: str
    is_primary_driver: bool
    summary: str
    patterns: Tuple[re.Pattern[str], ...]
    remediation_commands: Tuple[str, ...]


SIGNATURE_RULES: Tuple[_SignatureRule, ...] = (
    _SignatureRule(
        code="OOM_KILL",
        title="Container / Process OOMKill (Exit Code 137)",
        base_confidence=0.88,
        severity_hint="SEV-1",
        is_primary_driver=True,
        summary="Linux OOM killer or Docker cgroup memory limit terminated a worker process (SIGKILL / exit code 137).",
        patterns=(
            re.compile(r"exit(?:ed)?\s+(?:with\s+)?code\s+137\b", re.IGNORECASE),
            re.compile(r"\bstatus=137\b", re.IGNORECASE),
            re.compile(r"out of memory:\s*killed process", re.IGNORECASE),
            re.compile(r"\boom-?kill(?:ed|er)?\b", re.IGNORECASE),
            re.compile(r"memory cgroup out of memory", re.IGNORECASE),
            re.compile(r"status=9/KILL", re.IGNORECASE),
            re.compile(r"\bMemoryError\b|cannot allocate memory", re.IGNORECASE),
        ),
        remediation_commands=(
            "docker inspect --format '{{.Name}} OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}}' $(docker ps -aq)",
            "docker stats --no-stream --format 'table {{.Name}}\\t{{.MemUsage}}\\t{{.MemPerc}}'",
            "dmesg -T | grep -iE 'oom|killed process' | tail -n 20",
        ),
    ),
    _SignatureRule(
        code="SQLITE_BUSY",
        title="SQLite Write Lock Contention (SQLITE_BUSY)",
        base_confidence=0.86,
        severity_hint="SEV-2",
        is_primary_driver=True,
        summary="Concurrent writers saturated SQLite file-level locking, causing `database is locked` / `SQLITE_BUSY` failures.",
        patterns=(
            re.compile(r"database is locked", re.IGNORECASE),
            re.compile(r"\bSQLITE_BUSY\b", re.IGNORECASE),
            re.compile(r"database table is locked", re.IGNORECASE),
            re.compile(r"sqlite3\.OperationalError:.*locked", re.IGNORECASE),
        ),
        remediation_commands=(
            "sqlite3 /data/app.db 'PRAGMA journal_mode; PRAGMA busy_timeout; PRAGMA synchronous;'",
            "sqlite3 /data/app.db 'PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;'",
            "lsof +D /data | grep -i sqlite",
        ),
    ),
    _SignatureRule(
        code="DISK_FULL",
        title="Disk / Volume Exhaustion (ENOSPC)",
        base_confidence=0.90,
        severity_hint="SEV-1",
        is_primary_driver=True,
        summary="Host filesystem or Docker volume ran out of free space or inodes (`ENOSPC` / `No space left on device`).",
        patterns=(
            re.compile(r"\bENOSPC\b", re.IGNORECASE),
            re.compile(r"no space left on device", re.IGNORECASE),
            re.compile(r"disk\s+(?:is\s+)?full", re.IGNORECASE),
            re.compile(r"write failed:.*no space", re.IGNORECASE),
        ),
        remediation_commands=(
            "df -h && df -i",
            "docker system df -v",
            "du -xhd 2 /var/lib/docker /var/log | sort -hr | head -n 20",
        ),
    ),
    _SignatureRule(
        code="TLS_CERT_EXPIRY",
        title="TLS / SSL Certificate Expiry or Handshake Failure",
        base_confidence=0.89,
        severity_hint="SEV-1",
        is_primary_driver=True,
        summary="Expired or invalid TLS certificate caused HTTPS handshake failures for clients or upstream proxies.",
        patterns=(
            re.compile(r"certificate has expired", re.IGNORECASE),
            re.compile(r"x509:.*expired", re.IGNORECASE),
            re.compile(r"SSL_ERROR_EXPIRED_CERT_ALERT|CERT_HAS_EXPIRED", re.IGNORECASE),
            re.compile(r"SSL_do_handshake\(\) failed", re.IGNORECASE),
            re.compile(r"TLS handshake error.*certificate", re.IGNORECASE),
        ),
        remediation_commands=(
            "openssl s_client -connect localhost:443 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -dates -subject",
            "certbot certificates || caddy list-modules",
            "nginx -t && systemctl reload nginx",
        ),
    ),
    _SignatureRule(
        code="CONNECTION_POOL_EXHAUSTION",
        title="Database / Redis Connection Pool Exhaustion",
        base_confidence=0.83,
        severity_hint="SEV-2",
        is_primary_driver=True,
        summary="Exhausted DB/Redis connection pool slots caused request queuing, timeouts, and cascading latency spikes.",
        patterns=(
            re.compile(r"QueuePool limit of size", re.IGNORECASE),
            re.compile(r"connection pool exhausted", re.IGNORECASE),
            re.compile(r"too many clients already", re.IGNORECASE),
            re.compile(r"remaining connection slots are reserved", re.IGNORECASE),
            re.compile(r"max_connections|max number of clients reached", re.IGNORECASE),
            re.compile(r"PoolError|TimeoutError.*pool", re.IGNORECASE),
            re.compile(r"DB connection timeout", re.IGNORECASE),
        ),
        remediation_commands=(
            "docker exec -it redis redis-cli info clients",
            "ss -s && ss -tanp | grep -E '5432|6379|8000' | head -n 30",
            "docker compose logs --since 15m api | grep -iE 'pool|timeout|clients'",
        ),
    ),
    _SignatureRule(
        code="UPSTREAM_5XX_CASCADE",
        title="Upstream 502/504 Gateway & Timeout Cascade",
        base_confidence=0.74,
        severity_hint="SEV-1",
        is_primary_driver=False,
        summary="Reverse proxy (Nginx/Caddy) returned 502/503/504 errors due to dead, overloaded, or unresponsive upstream backends.",
        patterns=(
            re.compile(r"\bHTTP\s+50[234]\b", re.IGNORECASE),
            re.compile(r"\b502\s+Bad\s+Gateway\b|\b504\s+Gateway\s+Time-?out\b", re.IGNORECASE),
            re.compile(r"upstream timed out", re.IGNORECASE),
            re.compile(r"upstream prematurely closed connection", re.IGNORECASE),
            re.compile(r"connect\(\) failed \(111: Connection refused\) while connecting to upstream", re.IGNORECASE),
            re.compile(r"no live upstreams", re.IGNORECASE),
            re.compile(r"dial tcp .*: connect: connection refused", re.IGNORECASE),
        ),
        remediation_commands=(
            "docker compose ps && docker compose logs --tail=100 nginx api",
            "curl -sv --max-time 5 http://127.0.0.1:8000/health",
            "nginx -T | grep -E 'upstream|proxy_read_timeout|proxy_connect_timeout'",
        ),
    ),
    _SignatureRule(
        code="CRASH_LOOP_RESTART",
        title="Container / Service Crash-Loop Restarts",
        base_confidence=0.76,
        severity_hint="SEV-2",
        is_primary_driver=False,
        summary="Container or systemd unit repeatedly crashed and entered a restart loop.",
        patterns=(
            re.compile(r"\bRestarting\b", re.IGNORECASE),
            re.compile(r"\bCrashLoopBackOff\b", re.IGNORECASE),
            re.compile(r"Main process exited,\s*code=(?:exited|killed)", re.IGNORECASE),
            re.compile(r"Scheduled restart job|Start request repeated too quickly", re.IGNORECASE),
            re.compile(r"exited with code [1-9]\d*", re.IGNORECASE),
        ),
        remediation_commands=(
            "docker compose ps -a",
            "docker inspect --format '{{.Name}} Restarts={{.RestartCount}} Status={{.State.Status}}' $(docker ps -aq)",
            "journalctl -u docker --since '30 minutes ago' --no-pager | tail -n 50",
        ),
    ),
)

_RECOVERY_PATTERNS = (
    re.compile(r"\b(?:service\s+)?recovered\b", re.IGNORECASE),
    re.compile(r"ready to accept connections", re.IGNORECASE),
    re.compile(r"application startup complete", re.IGNORECASE),
    re.compile(r"health\s*check\s+(?:passed|ok|healthy)", re.IGNORECASE),
    re.compile(r"status[=:\s]+healthy", re.IGNORECASE),
)

# Causal precedence pairs: (upstream_root_cause, downstream_symptom)
_CAUSAL_PAIRS = {
    ("OOM_KILL", "UPSTREAM_5XX_CASCADE"),
    ("OOM_KILL", "CRASH_LOOP_RESTART"),
    ("SQLITE_BUSY", "UPSTREAM_5XX_CASCADE"),
    ("SQLITE_BUSY", "CONNECTION_POOL_EXHAUSTION"),
    ("CONNECTION_POOL_EXHAUSTION", "UPSTREAM_5XX_CASCADE"),
    ("DISK_FULL", "SQLITE_BUSY"),
    ("DISK_FULL", "CRASH_LOOP_RESTART"),
    ("DISK_FULL", "UPSTREAM_5XX_CASCADE"),
    ("TLS_CERT_EXPIRY", "UPSTREAM_5XX_CASCADE"),
    ("CRASH_LOOP_RESTART", "UPSTREAM_5XX_CASCADE"),
}


def _compute_recovery_metrics(
    events: Sequence[LogEvent],
    detected_at: Optional[str] = None,
    recovered_at: Optional[str] = None,
) -> RecoveryMetrics:
    error_events = [e for e in events if e.level in {"ERROR", "CRITICAL", "FATAL"}]
    if not error_events:
        return RecoveryMetrics(status="HEALTHY")

    incident_start_iso = error_events[0].timestamp
    last_error_iso = error_events[-1].timestamp
    dt_start = parse_timestamp(incident_start_iso)
    dt_last_err = parse_timestamp(last_error_iso)

    # Determine detection timestamp: explicit override, or first CRITICAL/FATAL, or 3rd error, or first error
    det_iso = detected_at
    if not det_iso:
        crit = next((e for e in error_events if e.level in {"CRITICAL", "FATAL"}), None)
        if crit is not None:
            det_iso = crit.timestamp
        elif len(error_events) >= 3:
            det_iso = error_events[2].timestamp
        else:
            det_iso = error_events[0].timestamp
    dt_det = parse_timestamp(det_iso)

    # Determine recovery timestamp: explicit override, or first recovery/healthy event strictly after last error
    rec_iso = recovered_at
    if not rec_iso and dt_last_err is not None:
        for ev in events:
            dt_ev = parse_timestamp(ev.timestamp)
            if dt_ev is None or dt_ev <= dt_last_err:
                continue
            if ev.level == "INFO" and (
                any(p.search(ev.message) for p in _RECOVERY_PATTERNS)
                or ev.metadata.get("status_code") == 200
            ):
                rec_iso = ev.timestamp
                break
    dt_rec = parse_timestamp(rec_iso) if rec_iso else None

    mttd: Optional[float] = None
    if dt_start and dt_det:
        mttd = round(max((dt_det - dt_start).total_seconds(), 0.0), 2)

    mttr: Optional[float] = None
    if dt_start and dt_rec:
        mttr = round(max((dt_rec - dt_start).total_seconds(), 0.0), 2)

    dt_end = dt_rec or dt_last_err
    duration = round(max((dt_end - dt_start).total_seconds(), 0.0), 2) if (dt_start and dt_end) else 0.0

    return RecoveryMetrics(
        incident_start_utc=format_utc_iso(dt_start) if dt_start else incident_start_iso,
        incident_start_wib=format_dual_tz(incident_start_iso),
        detected_at_utc=format_utc_iso(dt_det) if dt_det else det_iso,
        detected_at_wib=format_dual_tz(det_iso),
        recovered_at_utc=format_utc_iso(dt_rec) if dt_rec else None,
        recovered_at_wib=format_dual_tz(rec_iso) if rec_iso else None,
        mttd_seconds=mttd,
        mttr_seconds=mttr,
        duration_seconds=duration,
        status="RESOLVED" if dt_rec else "ONGOING",
    )


def analyze_incident(
    source: Union[str, Path, Iterable[Union[str, Dict[str, Any]]], IngestionResult],
    incident_id: str = "INC-AUTO-001",
    metrics: Optional[List[Dict[str, Any]]] = None,
    detected_at: Optional[str] = None,
    recovered_at: Optional[str] = None,
    default_service: str = "app",
) -> IncidentAnalysis:
    """Ingest multi-source logs, correlate bursts, rank probable root causes, and compute MTTD/MTTR."""
    ingestion = (
        source
        if isinstance(source, IngestionResult)
        else ingest_logs(source, default_service=default_service)
    )
    events = ingestion.events
    clusters = ingestion.clusters
    metric_anomalies = detect_metric_anomalies(metrics or [])

    # Match signature rules against all events
    matches_by_rule: Dict[str, List[Tuple[LogEvent, str]]] = defaultdict(list)
    rule_map = {r.code: r for r in SIGNATURE_RULES}

    for ev in events:
        haystack = f"{ev.message} {ev.raw_line}"
        for rule in SIGNATURE_RULES:
            for pat in rule.patterns:
                m = pat.search(haystack)
                if m:
                    matches_by_rule[rule.code].append((ev, m.group(0)))
                    break

    # Build initial root-cause candidates
    candidates: Dict[str, RootCauseCandidate] = {}
    for code, matched_pairs in matches_by_rule.items():
        rule = rule_map[code]
        matched_pairs.sort(key=lambda pair: (pair[0].timestamp, pair[0].line_number))
        evs = [p[0] for p in matched_pairs]
        services = sorted({e.service for e in evs})
        count = len(evs)

        # Confidence calibration: base + burst volume bonus + multi-service corroboration
        vol_bonus = min(0.08, 0.015 * max(count - 1, 0))
        conf = min(0.97, round(rule.base_confidence + vol_bonus, 2))

        evidence = [
            EvidenceLine(
                line_number=e.line_number,
                timestamp=e.timestamp,
                timestamp_wib=format_dual_tz(e.timestamp),
                service=e.service,
                level=e.level,
                raw_line=e.raw_line or e.message,
                matched_pattern=pat_str,
            )
            for e, pat_str in matched_pairs[:5]
        ]

        candidates[code] = RootCauseCandidate(
            code=code,
            title=rule.title,
            category="primary_root_cause" if rule.is_primary_driver else "contributing_cascade",
            confidence=conf,
            severity_hint=rule.severity_hint,
            summary=rule.summary,
            affected_services=services,
            event_count=count,
            first_seen=evs[0].timestamp,
            last_seen=evs[-1].timestamp,
            evidence=evidence,
            causal_links=[],
            remediation_commands=list(rule.remediation_commands),
        )

    # Temporal burst correlation across services
    for upstream_code, downstream_code in _CAUSAL_PAIRS:
        if upstream_code in candidates and downstream_code in candidates:
            up = candidates[upstream_code]
            down = candidates[downstream_code]
            dt_up = parse_timestamp(up.first_seen)
            dt_down = parse_timestamp(down.first_seen)
            if dt_up and dt_down:
                delta = (dt_down - dt_up).total_seconds()
                # Causal window: upstream appears before downstream (up to 15 min) or within 15s clock skew
                if -15.0 <= delta <= 900.0:
                    up.confidence = min(0.99, round(up.confidence + 0.07, 2))
                    up.category = "primary_root_cause"
                    if not rule_map[downstream_code].is_primary_driver or delta > 0:
                        down.category = "contributing_cascade"
                        down.confidence = max(0.55, round(down.confidence - 0.05, 2))
                    link_msg = (
                        f"{up.code} on {', '.join(up.affected_services)} preceded "
                        f"{down.code} on {', '.join(down.affected_services)} by {max(int(delta), 0)}s"
                    )
                    if link_msg not in up.causal_links:
                        up.causal_links.append(link_msg)
                    rev_msg = f"Triggered downstream by {up.code} ({up.title})"
                    if rev_msg not in down.causal_links:
                        down.causal_links.append(rev_msg)

    # Boost confidence if corroborating metric anomalies exist
    if metric_anomalies and candidates:
        anomaly_services = {a.service for a in metric_anomalies}
        for rc in candidates.values():
            if anomaly_services.intersection(rc.affected_services):
                rc.confidence = min(0.99, round(rc.confidence + 0.03, 2))

    # Rank candidates: primary_root_cause first, then highest confidence, then earliest onset
    ranked = sorted(
        candidates.values(),
        key=lambda c: (
            1 if c.category == "primary_root_cause" else 0,
            c.confidence,
            c.event_count,
        ),
        reverse=True,
    )

    # If no known signature matched but errors exist, emit a generic cluster-backed candidate
    error_events = [e for e in events if e.level in {"ERROR", "CRITICAL", "FATAL"}]
    if not ranked and error_events:
        top_cluster = clusters[0] if clusters else None
        ranked.append(
            RootCauseCandidate(
                code="UNCLASSIFIED_ERROR_BURST",
                title="Unclassified Application Error Burst",
                category="primary_root_cause",
                confidence=0.60,
                severity_hint="SEV-2",
                summary="Burst of application errors detected without a known infrastructure signature; inspect recent deploys and stack traces.",
                affected_services=sorted({e.service for e in error_events}),
                event_count=len(error_events),
                first_seen=error_events[0].timestamp,
                last_seen=error_events[-1].timestamp,
                evidence=[
                    EvidenceLine(
                        line_number=e.line_number,
                        timestamp=e.timestamp,
                        timestamp_wib=format_dual_tz(e.timestamp),
                        service=e.service,
                        level=e.level,
                        raw_line=e.raw_line or e.message,
                        matched_pattern=top_cluster.fingerprint if top_cluster else e.level,
                    )
                    for e in error_events[:3]
                ],
                remediation_commands=["docker compose logs --since 15m --tail=200"],
            )
        )

    # Compute overall severity
    if not error_events and not metric_anomalies:
        severity = "OK"
    elif any(rc.severity_hint == "SEV-1" for rc in ranked) or any(e.level in {"CRITICAL", "FATAL"} for e in error_events):
        severity = "SEV-1"
    elif ranked or len(error_events) >= 3 or metric_anomalies:
        severity = "SEV-2"
    else:
        severity = "SEV-3"

    # Primary & affected services
    affected_services = sorted({e.service for e in error_events} | {a.service for a in metric_anomalies})
    if ranked:
        primary_service = ranked[0].affected_services[0]
    elif clusters:
        primary_service = clusters[0].service
    elif metric_anomalies:
        primary_service = metric_anomalies[0].service
    else:
        primary_service = default_service

    # Recovery & detection timing metrics
    metrics_summary = _compute_recovery_metrics(events, detected_at=detected_at, recovered_at=recovered_at)

    # Correlated chronological timeline
    timeline: List[TimelineEntry] = []
    for rc in ranked:
        timeline.append(
            TimelineEntry(
                timestamp_utc=rc.first_seen,
                timestamp_wib=format_dual_tz(rc.first_seen),
                service=", ".join(rc.affected_services),
                category="ROOT_CAUSE",
                severity=rc.severity_hint,
                summary=f"[{rc.code}] {rc.title} ({rc.event_count} events, confidence {int(rc.confidence * 100)}%)",
            )
        )
    for cl in clusters[:6]:
        timeline.append(
            TimelineEntry(
                timestamp_utc=cl.first_seen,
                timestamp_wib=format_dual_tz(cl.first_seen),
                service=cl.service,
                category="LOG_BURST",
                severity=cl.severity,
                summary=f"x{cl.count} ({cl.burst_rate_per_min}/min): {cl.sample_message[:140]}",
            )
        )
    for anom in metric_anomalies[:5]:
        timeline.append(
            TimelineEntry(
                timestamp_utc=anom.timestamp,
                timestamp_wib=format_dual_tz(anom.timestamp),
                service=anom.service,
                category="METRIC_ANOMALY",
                severity="WARN",
                summary=f"Metric `{anom.metric}` spiked to {anom.value} (baseline {anom.baseline_mean}, z={anom.z_score})",
            )
        )
    if metrics_summary.recovered_at_utc:
        timeline.append(
            TimelineEntry(
                timestamp_utc=metrics_summary.recovered_at_utc,
                timestamp_wib=metrics_summary.recovered_at_wib or format_dual_tz(metrics_summary.recovered_at_utc),
                service=primary_service,
                category="RECOVERY",
                severity="INFO",
                summary=f"Service health restored (MTTR: {format_duration(metrics_summary.mttr_seconds)})",
            )
        )
    timeline.sort(key=lambda t: t.timestamp_utc)

    # Human-readable incident title
    if ranked:
        title = f"{ranked[0].title} affecting {primary_service}"
    elif metric_anomalies:
        title = f"Metric anomaly ({metric_anomalies[0].metric}) on {primary_service}"
    else:
        title = f"Healthy / No active incident on {primary_service}"

    return IncidentAnalysis(
        incident_id=incident_id,
        title=title,
        severity=severity,
        primary_service=primary_service,
        affected_services=affected_services,
        total_events=len(events),
        error_events=len(error_events),
        root_causes=ranked,
        clusters=clusters,
        metric_anomalies=metric_anomalies,
        timeline=timeline,
        metrics_summary=metrics_summary,
        source_counts=ingestion.source_counts,
    )
