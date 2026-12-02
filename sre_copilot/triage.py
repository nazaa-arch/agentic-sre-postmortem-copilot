"""Log clustering, metric anomaly detection, and root-cause correlation."""

from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass
class AlertCluster:
    fingerprint: str
    service: str
    severity: str
    count: int
    first_seen: str
    last_seen: str
    sample_message: str


@dataclass
class MetricAnomaly:
    metric: str
    service: str
    timestamp: str
    value: float
    baseline_mean: float
    z_score: float


@dataclass
class TriageReport:
    incident_id: str
    primary_service: str
    severity: str
    clusters: List[AlertCluster] = field(default_factory=list)
    anomalies: List[MetricAnomaly] = field(default_factory=list)
    hypotheses: List[str] = field(default_factory=list)
    timeline: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def normalize_message(message: str) -> str:
    """Strip variable IDs, numbers, and hex hashes to fingerprint error logs."""
    msg = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", message, flags=re.IGNORECASE)
    msg = re.sub(r"\b\d+(?:\.\d+)?\b", "<n>", msg)
    return re.sub(r"\s+", " ", msg).strip()


def cluster_logs(logs: List[Dict[str, Any]]) -> List[AlertCluster]:
    groups: Dict[tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for entry in logs:
        level = str(entry.get("level", "INFO")).upper()
        if level not in {"ERROR", "CRITICAL", "FATAL", "WARN"}:
            continue
        service = str(entry.get("service", "unknown"))
        msg = str(entry.get("message", ""))
        fp = normalize_message(msg)
        groups[(service, level, fp)].append(entry)

    clusters: List[AlertCluster] = []
    for (service, level, fp), items in groups.items():
        items_sorted = sorted(items, key=lambda x: str(x.get("timestamp", "")))
        clusters.append(
            AlertCluster(
                fingerprint=fp,
                service=service,
                severity=level,
                count=len(items),
                first_seen=str(items_sorted[0].get("timestamp", "")),
                last_seen=str(items_sorted[-1].get("timestamp", "")),
                sample_message=str(items_sorted[0].get("message", "")),
            )
        )
    clusters.sort(key=lambda c: c.count, reverse=True)
    return clusters


def detect_metric_anomalies(metrics: List[Dict[str, Any]], z_threshold: float = 2.0) -> List[MetricAnomaly]:
    by_series: Dict[tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for m in metrics:
        by_series[(str(m.get("service", "unknown")), str(m.get("metric", "latency_ms")))].append(m)

    anomalies: List[MetricAnomaly] = []
    for (service, metric_name), points in by_series.items():
        values = [float(p.get("value", 0.0)) for p in points]
        if len(values) < 3:
            continue
        for idx, point in enumerate(points):
            val = values[idx]
            baseline = [v for j, v in enumerate(values) if j != idx]
            mean = statistics.mean(baseline)
            stdev = max(statistics.pstdev(baseline), abs(mean) * 0.05, 1e-6)
            z = (val - mean) / stdev
            if z >= z_threshold:
                anomalies.append(
                    MetricAnomaly(
                        metric=metric_name,
                        service=service,
                        timestamp=str(point.get("timestamp", "")),
                        value=round(val, 3),
                        baseline_mean=round(mean, 3),
                        z_score=round(z, 2),
                    )
                )
    anomalies.sort(key=lambda a: a.z_score, reverse=True)
    return anomalies


def _build_hypotheses(clusters: List[AlertCluster], anomalies: List[MetricAnomaly]) -> List[str]:
    hypotheses: List[str] = []
    joined = " ".join(c.fingerprint.lower() for c in clusters)
    if "timeout" in joined or "deadline" in joined or "connection" in joined:
        hypotheses.append("Downstream dependency saturation or connection pool exhaustion causing request timeouts.")
    if "oom" in joined or "memory" in joined:
        hypotheses.append("Memory pressure / OOMKill triggering pod restarts.")
    if "429" in joined or "rate limit" in joined:
        hypotheses.append("Upstream API throttling or unbuffered traffic spike.")
    if anomalies:
        top = anomalies[0]
        hypotheses.append(
            f"Metric '{top.metric}' on {top.service} spiked to {top.value} (baseline {top.baseline_mean}, z={top.z_score})."
        )
    if not hypotheses:
        hypotheses.append("Investigate recent deployment diff and dependency health around first error timestamp.")
    return hypotheses


def triage_incident(
    incident_id: str,
    logs: List[Dict[str, Any]],
    metrics: List[Dict[str, Any]],
) -> TriageReport:
    clusters = cluster_logs(logs)
    anomalies = detect_metric_anomalies(metrics)
    primary_service = clusters[0].service if clusters else (anomalies[0].service if anomalies else "unknown")
    severity = "SEV-1" if any(c.severity in {"CRITICAL", "FATAL"} for c in clusters) else "SEV-2"

    timeline: List[str] = []
    for c in clusters[:5]:
        timeline.append(f"{c.first_seen} | LOG [{c.service}/{c.severity}] x{c.count}: {c.sample_message}")
    for a in anomalies[:5]:
        timeline.append(f"{a.timestamp} | METRIC [{a.service}/{a.metric}] value={a.value} (z={a.z_score})")
    timeline.sort()

    return TriageReport(
        incident_id=incident_id,
        primary_service=primary_service,
        severity=severity,
        clusters=clusters,
        anomalies=anomalies,
        hypotheses=_build_hypotheses(clusters, anomalies),
        timeline=timeline,
    )
