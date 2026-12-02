"""CLI entrypoint for Agentic SRE Alert Triage & Postmortem Copilot."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional

from .mcp_server import serve_stdio
from .postmortem import approve_postmortem, draft_postmortem
from .triage import triage_incident


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sre-copilot", description="SRE alert triage & HITL postmortem copilot.")
    sub = parser.add_subparsers(dest="command", required=True)

    triage_p = sub.add_parser("triage", help="Correlate logs & metrics JSON bundle and draft a postmortem.")
    triage_p.add_argument("bundle", help="JSON file containing {incident_id, logs, metrics}")
    triage_p.add_argument("--approve-by", default="", help="Optional human reviewer ID to sign off")
    triage_p.add_argument("--format", choices=["markdown", "json"], default="markdown")

    sub.add_parser("mcp", help="Start stdio MCP server.")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "mcp":
        serve_stdio()
        return 0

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
