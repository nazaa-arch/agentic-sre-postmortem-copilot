"""Blameless SRE postmortem, runbook, and omnichannel alert generator with HITL approval gate."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from .analyzer import IncidentAnalysis, RootCauseCandidate, format_dual_tz, format_duration
from .llm import LLMConfig, enrich_executive_narrative
from .triage import TriageReport


class PostmortemStatus(str, Enum):
    DRAFT = "DRAFT"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


@dataclass
class ActionItem:
    id: str
    priority: str  # P0, P1, P2
    category: str  # Mitigate, Prevent, Detect
    action: str
    owner: str
    sla: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AlertPayload:
    """Compact omnichannel alert payload for Telegram, WhatsApp, and generic webhooks."""

    incident_id: str
    severity: str
    title: str
    primary_service: str
    affected_services: List[str]
    top_root_cause: str
    confidence: float
    detected_at_wib: str
    mttd: str
    mttr: str
    status: str
    telegram_markdown: str
    whatsapp_text: str
    webhook_json: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PostmortemDraft:
    incident_id: str
    status: PostmortemStatus
    markdown: str
    requires_human_approval: bool = True
    approved_by: str = ""
    decision_note: str = ""
    decided_at: str = ""
    structured: Dict[str, Any] = field(default_factory=dict)
    alert_payload: Optional[AlertPayload] = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        return data


_FIVE_WHYS_TEMPLATES: Dict[str, List[str]] = {
    "OOM_KILL": [
        "Why did user requests fail? Upstream worker containers were abruptly terminated by SIGKILL (exit code 137).",
        "Why were worker containers terminated? Container memory consumption exceeded the configured cgroup / host RAM limit, invoking the Linux OOM killer.",
        "Why did memory usage exceed limits? Unbounded in-memory buffering or request concurrency spiked without memory backpressure.",
        "Why was the spike not caught before OOMKill? Memory saturation alerts at 80% RSS and container swap/cgroup guardrails were absent or too slow.",
        "Why were guardrails absent? Container memory reservations, worker `--max-requests` recycling, and load-test memory profiling were not enforced in CI/CD.",
    ],
    "SQLITE_BUSY": [
        "Why did API write requests fail? SQLite returned `database is locked` (`SQLITE_BUSY`) errors under concurrent load.",
        "Why was the SQLite database locked? Multiple API workers attempted simultaneous write transactions against a single SQLite file.",
        "Why did writers contend instead of queuing cleanly? `PRAGMA journal_mode=WAL` and an adequate `busy_timeout` (e.g., 5000ms) were not consistently applied or write transactions held locks too long.",
        "Why did write transactions hold locks too long? Long-running I/O or batch mutations executed inside open DB write transactions.",
        "Why was write concurrency not isolated? A dedicated single-writer queue or client-server RDBMS migration threshold was not defined for multi-worker deployments.",
    ],
    "DISK_FULL": [
        "Why did services fail to write state/logs? The host filesystem or Docker volume returned `ENOSPC` (`No space left on device`).",
        "Why did the disk fill up? Unbounded Docker container JSON logs, dangling images/volumes, or unrotated application artifacts consumed 100% of available space.",
        "Why did log/volume growth go unnoticed? Docker daemon log rotation (`max-size`/`max-file`) and host disk-usage alerts (<80% threshold) were not enforced.",
        "Why was automated cleanup not triggered? Scheduled disk hygiene (`docker system prune` / logrotate verification) was missing from VPS maintenance.",
        "Why was disk capacity not isolated? Persistent data volumes shared the root filesystem with ephemeral logs and build caches.",
    ],
    "TLS_CERT_EXPIRY": [
        "Why did HTTPS clients experience connection failures? The TLS handshake failed because the serving X.509 certificate had expired.",
        "Why was the certificate expired? Automated ACME/Certbot/Caddy renewal either failed silently or the reverse proxy did not reload the renewed certificate.",
        "Why did renewal failure go undetected? No synthetic TLS expiry probe alerted at 30/14/7 days before `notAfter`.",
        "Why was proxy reload not verified? Post-renewal deploy hooks did not validate the live served certificate serial/expiry.",
        "Why was certificate lifecycle monitoring missing? TLS expiry checks were not included in the standard VPS observability baseline.",
    ],
    "CONNECTION_POOL_EXHAUSTION": [
        "Why did API requests time out? The application exhausted all available DB/Redis connection pool slots.",
        "Why were all pool slots occupied? Slow downstream queries or leaked connections held slots longer than the pool checkout timeout.",
        "Why did slow queries saturate the entire pool? Per-query statement timeouts and circuit breakers were not configured to fail fast.",
        "Why was pool saturation not mitigated automatically? Pool utilization telemetry (`checked_out / pool_size`) lacked alerting and concurrency shedding.",
        "Why were pool sizing limits misaligned? Total `workers * pool_size` exceeded the downstream database `max_connections` budget.",
    ],
    "UPSTREAM_5XX_CASCADE": [
        "Why did users receive HTTP 502/504 errors? The reverse proxy (Nginx/Caddy) could not obtain timely responses from upstream backend containers.",
        "Why were upstream backends unresponsive? Backend workers were restarting, saturated, or blocked on downstream dependencies.",
        "Why did the reverse proxy cascade errors to all callers? Upstream health checks, keepalive tuning, and graceful retry/circuit-breaking policies were insufficient.",
        "Why was upstream degradation not isolated quickly? Readiness probes did not remove unhealthy workers from the upstream pool fast enough.",
        "Why did a single backend fault impact end users? Horizontal redundancy and graceful degradation fallbacks were not active.",
    ],
    "CRASH_LOOP_RESTART": [
        "Why did service availability drop? One or more containers/units entered a repeated crash-restart loop.",
        "Why did the process crash repeatedly on startup/runtime? An unhandled fatal error, bad config/secret, or resource exhaustion terminated the main process.",
        "Why did restarts not recover the service? The underlying fault persisted across restarts without backoff or automatic rollback.",
        "Why was the crash loop not halted automatically? Deployment health gates did not roll back failing releases after consecutive restart failures.",
        "Why was the failure mode not caught pre-production? Startup smoke tests and container healthcheck validation were not gating deployment.",
    ],
}

_ACTION_TEMPLATES: Dict[str, List[Dict[str, str]]] = {
    "OOM_KILL": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Set explicit Docker `mem_limit` / `mem_reservation` and enable Gunicorn/Uvicorn `--max-requests` worker recycling.",
            "owner": "Platform / SRE",
            "sla": "24h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Add cgroup memory RSS alert at 80% limit and OOMKill event webhook (Telegram/WhatsApp).",
            "owner": "Observability / SRE",
            "sla": "72h",
        },
        {
            "priority": "P2",
            "category": "Prevent",
            "action": "Profile peak request memory allocation and add bounded queues / streaming for large payloads.",
            "owner": "Backend Engineering",
            "sla": "14d",
        },
    ],
    "SQLITE_BUSY": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Enable `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000` on all SQLite connections.",
            "owner": "Backend Engineering",
            "sla": "24h",
        },
        {
            "priority": "P1",
            "category": "Prevent",
            "action": "Serialize writes through a single writer queue or migrate high-concurrency tables to PostgreSQL.",
            "owner": "Backend Engineering",
            "sla": "7d",
        },
        {
            "priority": "P2",
            "category": "Detect",
            "action": "Alert on `SQLITE_BUSY` error rate > 1/min and DB lock wait latency p99 > 250ms.",
            "owner": "Observability / SRE",
            "sla": "7d",
        },
    ],
    "DISK_FULL": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Configure Docker `json-file` log driver with `max-size: 50m` and `max-file: 3`, and prune dangling images/volumes.",
            "owner": "Platform / SRE",
            "sla": "24h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Add host disk & inode utilization alerts at 75% (WARN) and 85% (CRITICAL).",
            "owner": "Observability / SRE",
            "sla": "48h",
        },
        {
            "priority": "P2",
            "category": "Prevent",
            "action": "Isolate persistent database volumes onto a dedicated mount separate from `/var/log` and Docker overlay storage.",
            "owner": "Infrastructure",
            "sla": "14d",
        },
    ],
    "TLS_CERT_EXPIRY": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Renew TLS certificate immediately, verify `nginx -t` / Caddy reload, and confirm live `notAfter` via `openssl s_client`.",
            "owner": "Platform / SRE",
            "sla": "4h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Deploy synthetic TLS certificate expiry monitor alerting at 30d, 14d, and 7d before expiration.",
            "owner": "Observability / SRE",
            "sla": "72h",
        },
        {
            "priority": "P2",
            "category": "Prevent",
            "action": "Add automated post-renewal reload hook with live handshake verification in systemd timer.",
            "owner": "Infrastructure",
            "sla": "14d",
        },
    ],
    "CONNECTION_POOL_EXHAUSTION": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Align `pool_size * worker_count` below DB/Redis `max_connections` and enforce strict query & pool checkout timeouts.",
            "owner": "Backend Engineering",
            "sla": "24h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Export connection pool saturation metrics (`checked_out / max_size`) and alert above 80%.",
            "owner": "Observability / SRE",
            "sla": "72h",
        },
        {
            "priority": "P2",
            "category": "Prevent",
            "action": "Introduce PgBouncer / Redis connection multiplexing and circuit-breaker load shedding.",
            "owner": "Platform / SRE",
            "sla": "14d",
        },
    ],
    "UPSTREAM_5XX_CASCADE": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Tune Nginx/Caddy `proxy_connect_timeout`, `proxy_read_timeout`, and passive upstream health checks (`max_fails`/`fail_timeout`).",
            "owner": "Platform / SRE",
            "sla": "24h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Add fast-burn 5xx error budget alert (>1% 5xx over 2m) with automated log triage attachment.",
            "owner": "Observability / SRE",
            "sla": "72h",
        },
    ],
    "CRASH_LOOP_RESTART": [
        {
            "priority": "P0",
            "category": "Mitigate",
            "action": "Add Docker `HEALTHCHECK` and deployment rollback guard when container restart count exceeds 3 in 5 minutes.",
            "owner": "Platform / SRE",
            "sla": "48h",
        },
        {
            "priority": "P1",
            "category": "Detect",
            "action": "Alert on Docker container restart bursts (`RestartCount` delta > 2 within 5m).",
            "owner": "Observability / SRE",
            "sla": "72h",
        },
    ],
}


def _build_five_whys(root_causes: List[RootCauseCandidate]) -> List[str]:
    if root_causes and root_causes[0].code in _FIVE_WHYS_TEMPLATES:
        return list(_FIVE_WHYS_TEMPLATES[root_causes[0].code])
    return [
        "Why did the incident occur? An elevated burst of service errors degraded request handling.",
        "Why did errors propagate to users? Automated circuit breaking or graceful fallback did not isolate the fault.",
        "Why was the fault not detected earlier? Anomaly detection thresholds on error fingerprints and p99 latency were too coarse.",
        "Why did recovery take manual intervention? Automated runbook triage and self-healing health checks were not wired to alerts.",
        "Why was this gap present? Failure-mode chaos drills and pre-deploy log-signature checks were not part of the release checklist.",
    ]


def _build_action_items(root_causes: List[RootCauseCandidate]) -> List[ActionItem]:
    items: List[ActionItem] = []
    seen_actions: set[str] = set()
    idx = 1

    for rc in root_causes[:3]:
        for tmpl in _ACTION_TEMPLATES.get(rc.code, []):
            if tmpl["action"] in seen_actions:
                continue
            seen_actions.add(tmpl["action"])
            items.append(
                ActionItem(
                    id=f"AI-{idx:02d}",
                    priority=tmpl["priority"],
                    category=tmpl["category"],
                    action=tmpl["action"],
                    owner=tmpl["owner"],
                    sla=tmpl["sla"],
                )
            )
            idx += 1

    if not items:
        items.append(
            ActionItem(
                id="AI-01",
                priority="P1",
                category="Detect",
                action="Review recent deployment diff and add targeted log-fingerprint alert for this error signature.",
                owner="On-Call SRE",
                sla="48h",
            )
        )
    return items


def build_alert_payload(analysis: IncidentAnalysis) -> AlertPayload:
    """Build compact Telegram & WhatsApp incident alert payloads ready for omnichannel dispatch."""
    top_rc = analysis.root_causes[0] if analysis.root_causes else None
    top_cause_title = top_rc.title if top_rc else "Unclassified error burst"
    confidence = top_rc.confidence if top_rc else 0.5
    conf_pct = int(round(confidence * 100))

    ms = analysis.metrics_summary
    detected_wib = ms.detected_at_wib or format_dual_tz(ms.incident_start_utc)
    mttd_str = format_duration(ms.mttd_seconds) if ms.mttd_seconds is not None else "N/A"
    mttr_str = format_duration(ms.mttr_seconds) if ms.mttr_seconds is not None else "Ongoing"
    services_str = ", ".join(analysis.affected_services) or analysis.primary_service

    sev_icon = {"SEV-1": "🔴", "SEV-2": "🟠", "SEV-3": "🟡", "OK": "🟢"}.get(analysis.severity, "⚪")
    evidence_snippet = (
        top_rc.evidence[0].raw_line[:140]
        if (top_rc and top_rc.evidence)
        else "No error evidence lines captured."
    )
    first_cmd = top_rc.remediation_commands[0] if (top_rc and top_rc.remediation_commands) else "docker compose ps"

    telegram_md = (
        f"{sev_icon} *[{analysis.severity}] {analysis.incident_id}*\n"
        f"*Service:* `{analysis.primary_service}` (Affected: `{services_str}`)\n"
        f"*Probable Cause ({conf_pct}%):* {top_cause_title}\n"
        f"*Status:* `{ms.status}` | *Errors:* `{analysis.error_events}`\n"
        f"*Detected:* {detected_wib}\n"
        f"*MTTD / MTTR:* `{mttd_str}` / `{mttr_str}`\n"
        f"*Evidence:* `{evidence_snippet}`\n"
        f"*Quick Check:* `{first_cmd}`"
    )

    whatsapp_text = (
        f"{sev_icon} *[{analysis.severity}] Incident {analysis.incident_id}*\n"
        f"• *Service:* {analysis.primary_service} ({services_str})\n"
        f"• *Root Cause ({conf_pct}%):* {top_cause_title}\n"
        f"• *Status:* {ms.status} | *Errors:* {analysis.error_events}\n"
        f"• *Detected:* {detected_wib}\n"
        f"• *MTTD / MTTR:* {mttd_str} / {mttr_str}\n"
        f"• *Evidence:* _{evidence_snippet}_\n"
        f"• *Runbook:* `{first_cmd}`"
    )

    webhook_json = {
        "incident_id": analysis.incident_id,
        "severity": analysis.severity,
        "status": ms.status,
        "title": analysis.title,
        "primary_service": analysis.primary_service,
        "affected_services": analysis.affected_services,
        "top_root_cause": {
            "code": top_rc.code if top_rc else "UNKNOWN",
            "title": top_cause_title,
            "confidence": confidence,
        },
        "error_events": analysis.error_events,
        "detected_at_utc": ms.detected_at_utc,
        "detected_at_wib": detected_wib,
        "mttd_seconds": ms.mttd_seconds,
        "mttr_seconds": ms.mttr_seconds,
        "evidence": evidence_snippet,
        "quick_command": first_cmd,
    }

    return AlertPayload(
        incident_id=analysis.incident_id,
        severity=analysis.severity,
        title=analysis.title,
        primary_service=analysis.primary_service,
        affected_services=analysis.affected_services,
        top_root_cause=top_cause_title,
        confidence=confidence,
        detected_at_wib=detected_wib,
        mttd=mttd_str,
        mttr=mttr_str,
        status=ms.status,
        telegram_markdown=telegram_md,
        whatsapp_text=whatsapp_text,
        webhook_json=webhook_json,
    )


def generate_postmortem(
    analysis: IncidentAnalysis,
    enrich_with_llm: bool = False,
    llm_config: Optional[LLMConfig] = None,
) -> PostmortemDraft:
    """Generate a full blameless SRE postmortem (Markdown + JSON) and omnichannel alert payload."""
    ms = analysis.metrics_summary
    five_whys = _build_five_whys(analysis.root_causes)
    action_items = _build_action_items(analysis.root_causes)
    alert_payload = build_alert_payload(analysis)

    llm_summary: Optional[str] = None
    if enrich_with_llm:
        llm_summary = enrich_executive_narrative(analysis, config=llm_config)

    top_rc = analysis.root_causes[0] if analysis.root_causes else None
    if llm_summary:
        exec_summary = llm_summary
    elif top_rc:
        exec_summary = (
            f"During this {analysis.severity} incident, automated SRE triage correlated "
            f"{analysis.error_events} error event(s) across {len(analysis.affected_services) or 1} service(s) "
            f"(`{', '.join(analysis.affected_services) or analysis.primary_service}`). "
            f"The highest-ranked probable root cause is **{top_rc.title}** (`{top_rc.code}`, "
            f"confidence **{int(round(top_rc.confidence * 100))}%**). "
            f"In accordance with blameless SRE principles, this review focuses strictly on system resilience, "
            f"observability gaps, and automated guardrails."
        )
    else:
        exec_summary = (
            f"Automated SRE analysis inspected {analysis.total_events} log event(s) for `{analysis.primary_service}` "
            f"with severity `{analysis.severity}` and {analysis.error_events} error event(s)."
        )

    mttd_display = format_duration(ms.mttd_seconds) if ms.mttd_seconds is not None else "N/A"
    mttr_display = format_duration(ms.mttr_seconds) if ms.mttr_seconds is not None else "Ongoing / Unrecovered"
    duration_display = format_duration(ms.duration_seconds) if ms.duration_seconds is not None else "N/A"

    # Timeline table (WIB + UTC)
    timeline_rows = "\n".join(
        f"| {t.timestamp_wib} | `{t.service}` | `{t.category}` | {t.severity} | {t.summary} |"
        for t in analysis.timeline
    ) or "| N/A | - | - | - | No correlated events |"

    # Root causes & evidence
    rc_sections: List[str] = []
    for rank, rc in enumerate(analysis.root_causes, start=1):
        role_label = "Primary Root Cause" if rc.category == "primary_root_cause" else "Contributing Cascade"
        links_md = (
            "\n".join(f"  - Causal correlation: {lnk}" for lnk in rc.causal_links)
            if rc.causal_links
            else "  - Causal correlation: Direct primary signal"
        )
        ev_md = "\n".join(
            f"  - `L{ev.line_number}` [{ev.timestamp_wib}] `{ev.service}`: `{ev.raw_line[:180]}`"
            for ev in rc.evidence[:3]
        )
        rc_sections.append(
            f"### {rank}. {rc.title} (`{rc.code}` — {role_label}, Confidence: {int(round(rc.confidence * 100))}%)\n"
            f"- **Affected Services:** `{', '.join(rc.affected_services)}`\n"
            f"- **Event Count:** {rc.event_count} (First seen: {format_dual_tz(rc.first_seen)})\n"
            f"- **Analysis:** {rc.summary}\n"
            f"{links_md}\n"
            f"- **Evidence Log Lines:**\n{ev_md}"
        )
    rc_md = "\n\n".join(rc_sections) or "_No known failure signatures matched._"

    # 5-Whys
    whys_md = "\n".join(f"{i}. {w}" for i, w in enumerate(five_whys, start=1))

    # Action items table
    actions_md = "\n".join(
        f"| {a.id} | **{a.priority}** | {a.category} | {a.action} | {a.owner} | {a.sla} |"
        for a in action_items
    )

    # Deduplicated clusters
    clusters_md = "\n".join(
        f"| `{c.fingerprint_id}` | `{c.service}` | {c.severity} | {c.count} | {c.burst_rate_per_min}/min | `{c.fingerprint[:100]}` |"
        for c in analysis.clusters[:10]
    ) or "| - | - | - | 0 | 0/min | No error clusters |"

    # Runbook commands
    cmds: List[str] = []
    for rc in analysis.root_causes[:3]:
        for cmd in rc.remediation_commands:
            if cmd not in cmds:
                cmds.append(cmd)
    runbook_md = "\n".join(cmds) if cmds else "docker compose ps && docker compose logs --tail=100"

    markdown = f"""# Blameless SRE Postmortem: {analysis.incident_id}

- **Title:** {analysis.title}
- **Severity:** `{analysis.severity}`
- **Status:** `{ms.status}`
- **Primary Service:** `{analysis.primary_service}`
- **Affected Services:** `{', '.join(analysis.affected_services) or analysis.primary_service}`
- **Approval State:** PENDING_REVIEW (Human sign-off required before publishing)

## 1. Executive Summary
{exec_summary}

## 2. Impact & Detection / Recovery Metrics
| Metric | Value |
| --- | --- |
| Incident Start | {ms.incident_start_wib or 'N/A'} |
| Detected At | {ms.detected_at_wib or 'N/A'} |
| Recovered At | {ms.recovered_at_wib or 'Ongoing / Unrecovered'} |
| **MTTD (Mean Time To Detect)** | **{mttd_display}** |
| **MTTR (Mean Time To Recover)** | **{mttr_display}** |
| Total Incident Window | {duration_display} |
| Error / Total Log Events | {analysis.error_events} / {analysis.total_events} |
| Deduplicated Error Signatures | {len(analysis.clusters)} |

## 3. Correlated Timeline (Asia/Jakarta WIB & UTC)
| Timestamp (WIB / UTC) | Service | Category | Severity | Event Summary |
| --- | --- | --- | --- | --- |
{timeline_rows}

## 4. Root Cause & Contributing Factors
{rc_md}

## 5. 5-Whys Analysis
{whys_md}

## 6. Action Items (Pending Human Confirmation)
| ID | Priority | Category | Action | Owner | SLA |
| --- | --- | --- | --- | --- | --- |
{actions_md}

## 7. Docker / VPS Diagnostic & Remediation Runbook
```bash
{runbook_md}
```

## 8. Deduplicated Incident Fingerprints
| ID | Service | Level | Count | Burst Rate | Normalized Signature |
| --- | --- | --- | --- | --- | --- |
{clusters_md}
"""

    structured: Dict[str, Any] = {
        "incident_id": analysis.incident_id,
        "title": analysis.title,
        "severity": analysis.severity,
        "status": ms.status,
        "primary_service": analysis.primary_service,
        "affected_services": analysis.affected_services,
        "executive_summary": exec_summary,
        "llm_enriched": llm_summary is not None,
        "metrics_summary": ms.to_dict(),
        "timeline": [t.to_dict() for t in analysis.timeline],
        "root_causes": [rc.to_dict() for rc in analysis.root_causes],
        "five_whys": five_whys,
        "action_items": [a.to_dict() for a in action_items],
        "runbook_commands": cmds,
        "clusters": [c.to_dict() for c in analysis.clusters],
    }

    return PostmortemDraft(
        incident_id=analysis.incident_id,
        status=PostmortemStatus.PENDING_REVIEW,
        markdown=markdown,
        structured=structured,
        alert_payload=alert_payload,
    )


def draft_postmortem(report: TriageReport) -> PostmortemDraft:
    """Backward-compatible postmortem drafter for legacy TriageReport payloads."""
    timeline_md = "\n".join(f"- {item}" for item in report.timeline) or "- No correlated events"
    hypotheses_md = "\n".join(f"- {h}" for h in report.hypotheses)
    clusters_md = "\n".join(
        f"| {c.service} | {c.severity} | {c.count} | `{c.fingerprint}` |" for c in report.clusters
    ) or "| - | - | 0 | No error clusters |"

    md = f"""# Blameless Postmortem: {report.incident_id}

- **Primary Service:** {report.primary_service}
- **Severity:** {report.severity}
- **Approval State:** PENDING_REVIEW (Human sign-off required before publishing)

## 1. Executive Summary
Automated SRE triage correlated {len(report.clusters)} error cluster(s) and {len(report.anomalies)} metric anomaly/anomalies affecting `{report.primary_service}`.

## 2. Correlated Timeline
{timeline_md}

## 3. Top Error Clusters
| Service | Level | Count | Fingerprint |
| --- | --- | --- | --- |
{clusters_md}

## 4. Probable Root-Cause Hypotheses
{hypotheses_md}

## 5. Follow-up Action Items (Pending Human Confirmation)
- [ ] Verify root cause against deployment & config diff.
- [ ] Add regression alert or circuit-breaker threshold.
"""
    return PostmortemDraft(
        incident_id=report.incident_id,
        status=PostmortemStatus.PENDING_REVIEW,
        markdown=md,
        structured=report.to_dict(),
    )


def approve_postmortem(draft: PostmortemDraft, reviewer: str, note: str = "LGTM") -> PostmortemDraft:
    if not reviewer.strip():
        raise ValueError("Human reviewer identifier is required for approval.")
    draft.status = PostmortemStatus.APPROVED
    draft.approved_by = reviewer.strip()
    draft.decision_note = note.strip()
    draft.decided_at = datetime.now(timezone.utc).isoformat()
    draft.markdown = draft.markdown.replace(
        "PENDING_REVIEW (Human sign-off required before publishing)",
        f"APPROVED by {draft.approved_by} ({draft.decided_at})",
    )
    return draft


def reject_postmortem(draft: PostmortemDraft, reviewer: str, reason: str) -> PostmortemDraft:
    if not reviewer.strip():
        raise ValueError("Human reviewer identifier is required for rejection.")
    draft.status = PostmortemStatus.REJECTED
    draft.approved_by = reviewer.strip()
    draft.decision_note = reason.strip()
    draft.decided_at = datetime.now(timezone.utc).isoformat()
    return draft
