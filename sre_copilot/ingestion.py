"""Multi-source log & Docker container ingestion with normalization and deduplication.

Supports:
- Structured JSON / JSONL logs (FastAPI, structlog, Caddy JSON, Docker JSON driver)
- Docker Compose stdout/stderr logs (`service-1  | 2026-...` and container exit/restart events)
- Nginx / Caddy access logs (combined format with status & upstream timing)
- Nginx error logs (`YYYY/MM/DD HH:MM:SS [level] pid#tid: ...`)
- Systemd / syslog entries (RFC 3164 & RFC 5424, kernel OOM killer, service restarts)
- Generic plain-text timestamped logs
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

VALID_LEVELS = ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL", "FATAL")

_LEVEL_ALIASES = {
    "DBG": "DEBUG",
    "DEBUG": "DEBUG",
    "INF": "INFO",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WRN": "WARN",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "FATAL",
    "EMERGENCY": "FATAL",
    "FATAL": "FATAL",
    "PANIC": "FATAL",
}

# Regex patterns for multi-source log formats
_DOCKER_COMPOSE_RE = re.compile(
    r"^(?P<container>[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63})\s*\|\s*(?P<rest>.*)$"
)
_DOCKER_EXIT_RE = re.compile(
    r"^(?P<container>[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63})\s+exited\s+with\s+code\s+(?P<code>\d+)\s*$",
    re.IGNORECASE,
)
_DOCKER_RESTART_RE = re.compile(
    r"^(?:Container\s+)?(?P<container>[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63})\s+(?P<state>Restarting|OOMKilled|Killed)\b.*$",
    re.IGNORECASE,
)
_NGINX_ACCESS_RE = re.compile(
    r'^(?P<client>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?(?P<extra>.*)$'
)
_NGINX_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>[a-zA-Z]+)\]\s+\d+#\d+:\s+(?:\*\d+\s+)?(?P<msg>.*)$"
)
_SYSLOG_RFC5424_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>[a-zA-Z0-9_.-]+)\s+(?P<unit>[a-zA-Z0-9_./@-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_SYSLOG_RFC3164_RE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[a-zA-Z0-9_.-]+)\s+(?P<unit>[a-zA-Z0-9_./@-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_ISO_PREFIX_RE = re.compile(
    r"^\[?(?P<time>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+(?P<rest>.*)$"
)
_REDIS_PREFIX_RE = re.compile(
    r"^(?P<pid>\d+):[A-Z]\s+(?P<time>\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<sym>[.*#-])\s+(?P<msg>.*)$"
)
_LEVEL_TOKEN_RE = re.compile(
    r"^\s*(?:\[)?(?P<level>DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|EMERG|PANIC)(?:\])?[:\s-]+(?P<msg>.*)$",
    re.IGNORECASE,
)

# Normalization regexes for fingerprinting
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_IPV4_PORT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-f]{8,}\b", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?(?=\b|ms\b|us\b|ns\b|s\b|kb\b|mb\b|gb\b|b\b|%)", re.IGNORECASE)


@dataclass
class LogEvent:
    """Normalized log event across all supported log sources."""

    timestamp: str
    service: str
    level: str
    message: str
    source_format: str = "plain"
    raw_line: str = ""
    line_number: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LogCluster:
    """Deduplicated burst cluster of log events sharing a normalized signature."""

    fingerprint: str
    fingerprint_id: str
    service: str
    severity: str
    count: int
    first_seen: str
    last_seen: str
    duration_seconds: float
    burst_rate_per_min: float
    sample_message: str
    sample_raw_lines: List[str] = field(default_factory=list)
    source_formats: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IngestionResult:
    """Output of multi-source log ingestion and deduplication."""

    events: List[LogEvent]
    clusters: List[LogCluster]
    source_counts: Dict[str, int]
    service_counts: Dict[str, int]
    level_counts: Dict[str, int]
    total_lines: int
    parsed_lines: int
    skipped_lines: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "skipped_lines": self.skipped_lines,
            "source_counts": self.source_counts,
            "service_counts": self.service_counts,
            "level_counts": self.level_counts,
            "events": [e.to_dict() for e in self.events],
            "clusters": [c.to_dict() for c in self.clusters],
        }


def parse_timestamp(value: Any, default_year: Optional[int] = None) -> Optional[datetime]:
    """Normalize diverse timestamp formats into a UTC timezone-aware datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    raw = str(value).strip()
    if not raw:
        return None

    # Numeric epoch string
    if re.fullmatch(r"\d+(?:\.\d+)?", raw):
        ts = float(raw)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    # ISO-8601 (handles trailing Z, comma decimal, space separator)
    iso_candidate = raw.replace(",", ".")
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # Nginx access: 24/Dec/2026:10:00:05 +0000
    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%Y/%m/%d %H:%M:%S",
        "%d %b %Y %H:%M:%S.%f",
        "%d %b %Y %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue

    # Syslog RFC 3164: Dec 24 10:00:02 (no year)
    try:
        yr = default_year or datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{yr} {raw}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_level(level: Optional[str], message: str = "", status_code: Optional[int] = None) -> str:
    """Normalize log severity level with content-based escalation for critical signals."""
    if level:
        mapped = _LEVEL_ALIASES.get(str(level).strip().upper())
        if mapped:
            base = mapped
        else:
            base = "INFO"
    else:
        base = "INFO"

    if status_code is not None:
        if status_code >= 500:
            base = "ERROR"
        elif status_code in (408, 429) or status_code >= 400:
            if base == "INFO":
                base = "WARN"

    lower = message.lower()
    if any(
        k in lower
        for k in (
            "out of memory: killed process",
            "oomkilled",
            "oom-killer",
            "exit code 137",
            "exited with code 137",
            "no space left on device",
            "enospc",
            "fatal",
        )
    ):
        return "CRITICAL"
    if base in ("DEBUG", "INFO") and any(
        k in lower
        for k in (
            "database is locked",
            "sqlite_busy",
            "upstream timed out",
            "connection refused",
            "connection pool exhausted",
            "queuepool limit",
            "certificate has expired",
            "ssl handshake failed",
            "crashloopbackoff",
            "restarting",
            "traceback (most recent call last)",
            "502 bad gateway",
            "504 gateway",
        )
    ):
        return "ERROR"
    return base


def normalize_signature(message: str) -> str:
    """Normalize variable tokens (UUIDs, IPs, hashes, timestamps, numbers) into a stable log fingerprint."""
    msg = _ISO_TS_RE.sub("<ts>", message)
    msg = _UUID_RE.sub("<uuid>", msg)
    msg = _IPV4_PORT_RE.sub("<ip>", msg)
    msg = _HEX_RE.sub("<hex>", msg)
    msg = _NUM_RE.sub("<n>", msg)
    return re.sub(r"\s+", " ", msg).strip()


def _parse_json_payload(
    obj: Dict[str, Any],
    default_service: str,
    raw_line: str,
    line_number: int,
    fallback_ts: str,
    default_year: Optional[int],
) -> LogEvent:
    ts_raw = obj.get("timestamp") or obj.get("ts") or obj.get("time") or obj.get("@timestamp")
    dt = parse_timestamp(ts_raw, default_year=default_year)
    ts_iso = format_utc_iso(dt) if dt else fallback_ts

    # Caddy structured JSON log support
    is_caddy = "request" in obj and isinstance(obj.get("request"), dict) and "status" in obj
    service = str(
        obj.get("service")
        or obj.get("container")
        or obj.get("app")
        or obj.get("logger")
        or ("caddy" if is_caddy else default_service)
    )
    status_code = obj.get("status") if isinstance(obj.get("status"), int) else None
    msg = str(obj.get("message") or obj.get("msg") or obj.get("error") or "")
    if is_caddy:
        req = obj["request"]
        method = req.get("method", "GET")
        uri = req.get("uri", "/")
        err_detail = obj.get("err") or obj.get("error") or ""
        msg = f'{method} {uri} -> HTTP {status_code} {msg} {err_detail}'.strip()

    level = normalize_level(
        obj.get("level") or obj.get("severity") or obj.get("lvl"),
        message=msg,
        status_code=status_code,
    )
    meta = {k: v for k, v in obj.items() if k not in {"timestamp", "ts", "time", "@timestamp", "service", "level", "message", "msg"}}
    if status_code is not None:
        meta["status_code"] = status_code

    return LogEvent(
        timestamp=ts_iso,
        service=service,
        level=level,
        message=msg,
        source_format="caddy_json" if is_caddy else "json",
        raw_line=raw_line,
        line_number=line_number,
        metadata=meta,
    )


def parse_log_line(
    line: str,
    line_number: int = 1,
    default_service: str = "app",
    fallback_ts: Optional[str] = None,
    default_year: Optional[int] = None,
) -> Optional[LogEvent]:
    """Auto-detect format and parse a single log line into a normalized LogEvent."""
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if not stripped:
        return None

    fallback = fallback_ts or format_utc_iso(datetime.now(timezone.utc))

    # 1. Pure JSON line
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return _parse_json_payload(obj, default_service, raw, line_number, fallback, default_year)
        except json.JSONDecodeError:
            pass

    # 2. Docker Compose container lifecycle events (exit / restart)
    exit_m = _DOCKER_EXIT_RE.match(stripped)
    if exit_m:
        container = exit_m.group("container")
        code = int(exit_m.group("code"))
        msg = f"Container {container} exited with code {code}"
        lvl = "CRITICAL" if code == 137 else ("ERROR" if code != 0 else "INFO")
        return LogEvent(
            timestamp=fallback,
            service=container,
            level=lvl,
            message=msg,
            source_format="docker_compose",
            raw_line=raw,
            line_number=line_number,
            metadata={"container": container, "exit_code": code},
        )

    restart_m = _DOCKER_RESTART_RE.match(stripped)
    if restart_m:
        container = restart_m.group("container")
        state = restart_m.group("state")
        lvl = "CRITICAL" if "oom" in state.lower() else "ERROR"
        return LogEvent(
            timestamp=fallback,
            service=container,
            level=lvl,
            message=stripped,
            source_format="docker_compose",
            raw_line=raw,
            line_number=line_number,
            metadata={"container": container, "container_state": state},
        )

    # 3. Docker Compose prefixed line (`service-1 | ...`)
    dc_m = _DOCKER_COMPOSE_RE.match(stripped)
    if dc_m:
        container = dc_m.group("container")
        rest = dc_m.group("rest").strip()
        inner = parse_log_line(
            rest,
            line_number=line_number,
            default_service=container,
            fallback_ts=fallback,
            default_year=default_year,
        )
        if inner is not None:
            inner.service = container
            inner.raw_line = raw
            inner.metadata["container"] = container
            if inner.source_format == "plain":
                inner.source_format = "docker_compose"
            else:
                inner.metadata["inner_format"] = inner.source_format
                inner.source_format = "docker_compose"
            return inner

    # 4. Nginx access log
    na_m = _NGINX_ACCESS_RE.match(stripped)
    if na_m:
        dt = parse_timestamp(na_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        status = int(na_m.group("status"))
        method = na_m.group("method")
        path = na_m.group("path")
        extra = (na_m.group("extra") or "").strip()
        msg = f"{method} {path} -> HTTP {status}" + (f" {extra}" if extra else "")
        lvl = normalize_level(None, message=msg, status_code=status)
        return LogEvent(
            timestamp=ts_iso,
            service=default_service if default_service != "app" else "nginx",
            level=lvl,
            message=msg,
            source_format="nginx_access",
            raw_line=raw,
            line_number=line_number,
            metadata={"client": na_m.group("client"), "method": method, "path": path, "status_code": status},
        )

    # 5. Nginx error log
    ne_m = _NGINX_ERROR_RE.match(stripped)
    if ne_m:
        dt = parse_timestamp(ne_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        msg = ne_m.group("msg").strip()
        lvl = normalize_level(ne_m.group("level"), message=msg)
        return LogEvent(
            timestamp=ts_iso,
            service=default_service if default_service != "app" else "nginx",
            level=lvl,
            message=msg,
            source_format="nginx_error",
            raw_line=raw,
            line_number=line_number,
            metadata={},
        )

    # 6. Syslog RFC 5424 / journalctl ISO
    s5_m = _SYSLOG_RFC5424_RE.match(stripped)
    if s5_m:
        dt = parse_timestamp(s5_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        msg = s5_m.group("msg").strip()
        unit = s5_m.group("unit")
        lvl = normalize_level(None, message=msg)
        return LogEvent(
            timestamp=ts_iso,
            service=unit,
            level=lvl,
            message=msg,
            source_format="syslog",
            raw_line=raw,
            line_number=line_number,
            metadata={"host": s5_m.group("host"), "pid": s5_m.group("pid")},
        )

    # 7. Syslog RFC 3164 (`Dec 24 10:00:02 host kernel: ...`)
    s3_m = _SYSLOG_RFC3164_RE.match(stripped)
    if s3_m:
        dt = parse_timestamp(s3_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        msg = s3_m.group("msg").strip()
        unit = s3_m.group("unit")
        lvl = normalize_level(None, message=msg)
        return LogEvent(
            timestamp=ts_iso,
            service=unit,
            level=lvl,
            message=msg,
            source_format="syslog",
            raw_line=raw,
            line_number=line_number,
            metadata={"host": s3_m.group("host"), "pid": s3_m.group("pid")},
        )

    # 8. Redis log format (`1:M 24 Dec 2026 10:00:01.123 # ...`)
    rd_m = _REDIS_PREFIX_RE.match(stripped)
    if rd_m:
        dt = parse_timestamp(rd_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        sym = rd_m.group("sym")
        msg = rd_m.group("msg").strip()
        base_lvl = "WARN" if sym == "#" else "INFO"
        lvl = normalize_level(base_lvl, message=msg)
        return LogEvent(
            timestamp=ts_iso,
            service=default_service if default_service != "app" else "redis",
            level=lvl,
            message=msg,
            source_format="plain",
            raw_line=raw,
            line_number=line_number,
            metadata={"pid": rd_m.group("pid")},
        )

    # 9. ISO-prefixed generic log line
    iso_m = _ISO_PREFIX_RE.match(stripped)
    if iso_m:
        dt = parse_timestamp(iso_m.group("time"), default_year=default_year)
        ts_iso = format_utc_iso(dt) if dt else fallback
        rest = iso_m.group("rest").strip()
        # Check if rest is JSON or Nginx after Docker timestamp
        if rest.startswith("{") and rest.endswith("}"):
            try:
                obj = json.loads(rest)
                if isinstance(obj, dict):
                    ev = _parse_json_payload(obj, default_service, raw, line_number, ts_iso, default_year)
                    if not (obj.get("timestamp") or obj.get("ts") or obj.get("time")):
                        ev.timestamp = ts_iso
                    return ev
            except json.JSONDecodeError:
                pass
        lvl_m = _LEVEL_TOKEN_RE.match(rest)
        if lvl_m:
            msg = lvl_m.group("msg").strip()
            lvl = normalize_level(lvl_m.group("level"), message=msg)
        else:
            msg = rest
            lvl = normalize_level(None, message=msg)
        return LogEvent(
            timestamp=ts_iso,
            service=default_service,
            level=lvl,
            message=msg,
            source_format="plain",
            raw_line=raw,
            line_number=line_number,
            metadata={},
        )

    # 10. Plain line with optional level prefix
    lvl_m = _LEVEL_TOKEN_RE.match(stripped)
    if lvl_m:
        msg = lvl_m.group("msg").strip()
        lvl = normalize_level(lvl_m.group("level"), message=msg)
    else:
        msg = stripped
        lvl = normalize_level(None, message=msg)

    return LogEvent(
        timestamp=fallback,
        service=default_service,
        level=lvl,
        message=msg,
        source_format="plain",
        raw_line=raw,
        line_number=line_number,
        metadata={},
    )


def deduplicate_events(events: Sequence[LogEvent], include_levels: Optional[set[str]] = None) -> List[LogCluster]:
    """Cluster burst error/warning events into deduplicated incident fingerprints."""
    levels = include_levels or {"WARN", "ERROR", "CRITICAL", "FATAL"}
    groups: Dict[tuple[str, str, str], List[LogEvent]] = defaultdict(list)

    for ev in events:
        if ev.level not in levels:
            continue
        fp = normalize_signature(ev.message)
        groups[(ev.service, ev.level, fp)].append(ev)

    clusters: List[LogCluster] = []
    for (service, level, fp), items in groups.items():
        items_sorted = sorted(items, key=lambda e: (e.timestamp, e.line_number))
        first_ts = items_sorted[0].timestamp
        last_ts = items_sorted[-1].timestamp
        dt_first = parse_timestamp(first_ts)
        dt_last = parse_timestamp(last_ts)
        duration = max((dt_last - dt_first).total_seconds(), 0.0) if (dt_first and dt_last) else 0.0
        burst_rate = round((len(items) / max(duration / 60.0, 1.0 / 60.0)), 2) if len(items) > 1 else 1.0
        fp_id = hashlib.sha1(f"{service}|{level}|{fp}".encode("utf-8")).hexdigest()[:10]
        formats = sorted({e.source_format for e in items_sorted})
        samples = [e.raw_line or e.message for e in items_sorted[:3]]

        clusters.append(
            LogCluster(
                fingerprint=fp,
                fingerprint_id=fp_id,
                service=service,
                severity=level,
                count=len(items),
                first_seen=first_ts,
                last_seen=last_ts,
                duration_seconds=round(duration, 2),
                burst_rate_per_min=burst_rate,
                sample_message=items_sorted[0].message,
                sample_raw_lines=samples,
                source_formats=formats,
            )
        )

    severity_rank = {"FATAL": 4, "CRITICAL": 3, "ERROR": 2, "WARN": 1}
    clusters.sort(key=lambda c: (c.count, severity_rank.get(c.severity, 0)), reverse=True)
    return clusters


def ingest_logs(
    source: Union[str, Path, Iterable[Union[str, Dict[str, Any]]]],
    default_service: str = "app",
    default_year: Optional[int] = None,
) -> IngestionResult:
    """Ingest logs from raw text, a file/directory path, or an iterable of strings/dicts."""
    lines: List[Union[str, Dict[str, Any]]] = []

    if isinstance(source, Path):
        if source.is_dir():
            for fp in sorted(source.rglob("*")):
                if fp.is_file() and fp.suffix.lower() in {".log", ".txt", ".jsonl", ".ndjson", ".json"}:
                    content = fp.read_text(encoding="utf-8", errors="replace")
                    if fp.suffix.lower() == ".json":
                        try:
                            data = json.loads(content)
                            if isinstance(data, list):
                                lines.extend(data)
                                continue
                            if isinstance(data, dict) and isinstance(data.get("logs"), list):
                                lines.extend(data["logs"])
                                continue
                        except json.JSONDecodeError:
                            pass
                    lines.extend(content.splitlines())
        else:
            content = source.read_text(encoding="utf-8", errors="replace")
            if source.suffix.lower() == ".json":
                try:
                    data = json.loads(content)
                    if isinstance(data, list):
                        lines.extend(data)
                    elif isinstance(data, dict) and isinstance(data.get("logs"), list):
                        lines.extend(data["logs"])
                    else:
                        lines.extend(content.splitlines())
                except json.JSONDecodeError:
                    lines.extend(content.splitlines())
            else:
                lines.extend(content.splitlines())
    elif isinstance(source, str):
        lines.extend(source.splitlines())
    else:
        lines.extend(source)

    events: List[LogEvent] = []
    source_counts: Dict[str, int] = defaultdict(int)
    service_counts: Dict[str, int] = defaultdict(int)
    level_counts: Dict[str, int] = defaultdict(int)
    skipped = 0
    last_seen_ts: Optional[str] = None

    # First pass to infer reference year if any ISO/Nginx timestamp is present
    inferred_year = default_year
    if inferred_year is None:
        for item in lines:
            if isinstance(item, str):
                m = re.search(r"\b(20\d{2})[-/]", item)
                if m:
                    inferred_year = int(m.group(1))
                    break

    for idx, item in enumerate(lines, start=1):
        ev: Optional[LogEvent] = None
        if isinstance(item, dict):
            ev = _parse_json_payload(
                item,
                default_service=default_service,
                raw_line=json.dumps(item, ensure_ascii=False),
                line_number=idx,
                fallback_ts=last_seen_ts or format_utc_iso(datetime.now(timezone.utc)),
                default_year=inferred_year,
            )
        elif isinstance(item, str):
            ev = parse_log_line(
                item,
                line_number=idx,
                default_service=default_service,
                fallback_ts=last_seen_ts,
                default_year=inferred_year,
            )
        if ev is None:
            skipped += 1
            continue
        last_seen_ts = ev.timestamp
        events.append(ev)
        source_counts[ev.source_format] += 1
        service_counts[ev.service] += 1
        level_counts[ev.level] += 1

    events.sort(key=lambda e: (e.timestamp, e.line_number))
    clusters = deduplicate_events(events)

    return IngestionResult(
        events=events,
        clusters=clusters,
        source_counts=dict(source_counts),
        service_counts=dict(service_counts),
        level_counts=dict(level_counts),
        total_lines=len(lines),
        parsed_lines=len(events),
        skipped_lines=skipped,
    )
