"""Zero-dependency stdio MCP (JSON-RPC 2.0) server for SRE triage & HITL postmortems."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from .postmortem import approve_postmortem, draft_postmortem
from .triage import triage_incident

_DRAFTS: Dict[str, Any] = {}

TOOLS = [
    {
        "name": "triage_alerts",
        "description": "Cluster error logs, detect metric anomalies, and correlate an incident timeline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "logs": {"type": "array"},
                "metrics": {"type": "array"},
            },
            "required": ["incident_id", "logs", "metrics"],
        },
    },
    {
        "name": "draft_postmortem",
        "description": "Generate a blameless postmortem draft in PENDING_REVIEW state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "logs": {"type": "array"},
                "metrics": {"type": "array"},
            },
            "required": ["incident_id", "logs", "metrics"],
        },
    },
    {
        "name": "approve_postmortem",
        "description": "Record human-in-the-loop approval for a drafted postmortem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "reviewer": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["incident_id", "reviewer"],
        },
    },
]


def handle_rpc_request(req: Dict[str, Any]) -> Dict[str, Any]:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "sre-postmortem-copilot", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "triage_alerts":
            report = triage_incident(args["incident_id"], args.get("logs", []), args.get("metrics", []))
            result_data = report.to_dict()
        elif name == "draft_postmortem":
            report = triage_incident(args["incident_id"], args.get("logs", []), args.get("metrics", []))
            draft = draft_postmortem(report)
            _DRAFTS[draft.incident_id] = draft
            result_data = draft.to_dict()
        elif name == "approve_postmortem":
            inc_id = args["incident_id"]
            if inc_id not in _DRAFTS:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown draft {inc_id}"}}
            approved = approve_postmortem(_DRAFTS[inc_id], reviewer=args["reviewer"], note=args.get("note", "Approved"))
            result_data = approved.to_dict()
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool {name}"}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(result_data)}]},
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = json.loads(raw)
        resp = handle_rpc_request(req)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
