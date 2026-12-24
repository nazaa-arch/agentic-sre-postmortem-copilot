"""CLI entrypoint for Agentic SRE Alert Triage & Postmortem Copilot.

Subcommands:
- `analyze`: Ingest multi-source Docker/Nginx/JSON/syslog logs and rank probable root causes.
- `postmortem`: Generate blameless SRE postmortem (Markdown + JSON) in WIB+UTC + alert payload.
- `watch-once`: One-shot incident watcher for cron/systemd timers emitting Telegram/WhatsApp alerts.
- `serve`: Start the FastAPI HTTP server (`uvicorn`).
- `triage`: Legacy JSON bundle triage command (preserved for backward compatibility).
- `mcp`: Start stdio MCP (JSON-RPC 2.0) server.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .analyzer import analyze_incident, format_duration
from .mcp_server import serve_stdio
from .postmortem import approve_postmortem, build_alert_payload, draft_postmortem, generate_postmortem
from .triage import triage_incident

_SEVERITY_ORDER = {"OK": 0, "SEV-3": 1, "SEV-2": 2, "SEV-1": 3}


def _load_source(path_arg: str) -> Any:
    if path_arg == "-":
        return sys.stdin.read()
    p = Path(path_arg)
    if not p.exists():
        raise FileNotFoundError(f"Log source not found: {path_arg}")
    return p


def _load_metrics(metrics_path: Optional[str]) -> List[Dict[str, Any]]:
    if not metrics_path:
        return []
    data = json.loads(Path(metrics_path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("metrics"), list):
        return data["metrics"]
    return []


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sre-copilot",
        description="Automated Docker/VPS log monitoring, root-cause triage, and blameless SRE postmortem copilot.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. analyze
    analyze_p = sub.add_parser("analyze", help="Ingest multi-source logs and run root-cause anomaly triage.")
    analyze_p.add_argument("source", help="Log file, directory of logs, or '-' for stdin")
    analyze_p.add_argument("--incident-id", default="INC-CLI-001", help="Incident identifier")
    analyze_p.add_argument("--metrics", default=None, help="Optional JSON file containing metric points")
    analyze_p.add_argument("--detected-at", default=None, help="Optional explicit detection timestamp (ISO-8601)")
    analyze_p.add_argument("--recovered-at", default=None, help="Optional explicit recovery timestamp (ISO-8601)")
    analyze_p.add_argument("--format", choices=["json", "text"], default="text")

    # 2. postmortem
    pm_p = sub.add_parser("postmortem", help="Generate blameless SRE postmortem (Markdown/JSON) & alert payload.")
    pm_p.add_argument("source", help="Log file, directory of logs, or '-' for stdin")
    pm_p.add_argument("--incident-id", default="INC-CLI-001", help="Incident identifier")
    pm_p.add_argument("--metrics", default=None, help="Optional JSON file containing metric points")
    pm_p.add_argument("--detected-at", default=None, help="Optional explicit detection timestamp (ISO-8601)")
    pm_p.add_argument("--recovered-at", default=None, help="Optional explicit recovery timestamp (ISO-8601)")
    pm_p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    pm_p.add_argument("--output", default=None, help="Optional path to write postmortem output")
    pm_p.add_argument("--alert", action="store_true", help="Also emit Telegram/WhatsApp alert summary")
    pm_p.add_argument("--approve-by", default="", help="Optional human reviewer ID to sign off")
    pm_p.add_argument("--llm", action="store_true", help="Enable optional OpenAI-compatible narrative enrichment")

    # 3. watch-once
    watch_p = sub.add_parser("watch-once", help="Run a one-shot check on logs and emit an incident alert if triggered.")
    watch_p.add_argument("source", help="Log file, directory of logs, or '-' for stdin")
    watch_p.add_argument("--incident-id", default="INC-WATCH-001", help="Incident identifier")
    watch_p.add_argument("--min-severity", choices=["SEV-1", "SEV-2", "SEV-3"], default="SEV-2")
    watch_p.add_argument("--alert-format", choices=["telegram", "whatsapp", "json"], default="json")
    watch_p.add_argument(
        "--exit-on-alert",
        action="store_true",
        help="Return exit code 2 when an alert is triggered (useful for cron/CI checks)",
    )

    # 4. serve
    serve_p = sub.add_parser("serve", help="Start the FastAPI SRE Copilot HTTP server.")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")

    # 5. legacy triage
    triage_p = sub.add_parser("triage", help="Correlate legacy logs & metrics JSON bundle and draft a postmortem.")
    triage_p.add_argument("bundle", help="JSON file containing {incident_id, logs, metrics}")
    triage_p.add_argument("--approve-by", default="", help="Optional human reviewer ID to sign off")
    triage_p.add_argument("--format", choices=["markdown", "json"], default="markdown")

    # 6. mcp
    sub.add_parser("mcp", help="Start stdio MCP server.")
    return parser


def _render_analysis_text(analysis: Any) -> str:
    ms = analysis.metrics_summary
    lines = [
        f"Incident: {analysis.incident_id} | Severity: {analysis.severity} | Status: {ms.status}",
        f"Title: {analysis.title}",
        f"Primary Service: {analysis.primary_service} | Affected: {', '.join(analysis.affected_services) or 'none'}",
        f"Events: {analysis.error_events} errors / {analysis.total_events} total | Clusters: {len(analysis.clusters)}",
        f"MTTD: {format_duration(ms.mttd_seconds) if ms.mttd_seconds is not None else 'N/A'} | "
        f"MTTR: {format_duration(ms.mttr_seconds) if ms.mttr_seconds is not None else 'Ongoing'}",
        "",
        "Ranked Root Causes:",
    ]
    for i, rc in enumerate(analysis.root_causes, start=1):
        lines.append(
            f"  {i}. [{rc.code}] {rc.title} ({int(round(rc.confidence * 100))}%, {rc.category}, {rc.event_count} events)"
        )
        for lnk in rc.causal_links:
            lines.append(f"     -> {lnk}")
    if not analysis.root_causes:
        lines.append("  (none detected)")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        serve_stdio()
        return 0

    if args.command == "serve":
        import uvicorn

        uvicorn.run("sre_copilot.api:app", host=args.host, port=args.port, reload=False)
        return 0

    if args.command == "analyze":
        src = _load_source(args.source)
        analysis = analyze_incident(
            source=src,
            incident_id=args.incident_id,
            metrics=_load_metrics(args.metrics),
            detected_at=args.detected_at,
            recovered_at=args.recovered_at,
        )
        if args.format == "json":
            print(json.dumps(analysis.to_dict(), indent=2))
        else:
            print(_render_analysis_text(analysis))
        return 0

    if args.command == "postmortem":
        src = _load_source(args.source)
        analysis = analyze_incident(
            source=src,
            incident_id=args.incident_id,
            metrics=_load_metrics(args.metrics),
            detected_at=args.detected_at,
            recovered_at=args.recovered_at,
        )
        draft = generate_postmortem(analysis, enrich_with_llm=args.llm)
        if args.approve_by:
            approve_postmortem(draft, reviewer=args.approve_by)

        output_text = json.dumps(draft.to_dict(), indent=2) if args.format == "json" else draft.markdown
        if args.output:
            Path(args.output).write_text(output_text, encoding="utf-8")
        print(output_text)
        if args.alert and draft.alert_payload and args.format == "markdown":
            print("\n--- TELEGRAM ALERT ---\n" + draft.alert_payload.telegram_markdown)
            print("\n--- WHATSAPP ALERT ---\n" + draft.alert_payload.whatsapp_text)
        return 0

    if args.command == "watch-once":
        src = _load_source(args.source)
        analysis = analyze_incident(source=src, incident_id=args.incident_id)
        threshold = _SEVERITY_ORDER.get(args.min_severity, 2)
        triggered = _SEVERITY_ORDER.get(analysis.severity, 0) >= threshold
        alert = build_alert_payload(analysis)

        if args.alert_format == "telegram":
            print(alert.telegram_markdown if triggered else f"OK: No incident >= {args.min_severity}")
        elif args.alert_format == "whatsapp":
            print(alert.whatsapp_text if triggered else f"OK: No incident >= {args.min_severity}")
        else:
            print(
                json.dumps(
                    {
                        "alert_triggered": triggered,
                        "severity": analysis.severity,
                        "alert": alert.to_dict() if triggered else None,
                    },
                    indent=2,
                )
            )
        return 2 if (triggered and args.exit_on_alert) else 0

    # Legacy `triage` command
    payload = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
    report = triage_incident(
        incident_id=payload.get("incident_id", "INC-001"),
        logs=payload.get("logs", []),
        metrics=payload.get("metrics", []),
    )
    draft = draft_postmortem(report)
    if args.approve_by:
        approve_postmortem(draft, reviewer=args.approve_by)

    if args.format == "json":
        print(json.dumps({"triage": report.to_dict(), "postmortem": draft.to_dict()}, indent=2))
    else:
        print(draft.markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
