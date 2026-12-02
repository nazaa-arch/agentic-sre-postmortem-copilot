import json
import unittest

from sre_copilot.mcp_server import handle_rpc_request
from sre_copilot.postmortem import PostmortemStatus, approve_postmortem, draft_postmortem, reject_postmortem
from sre_copilot.triage import triage_incident


SAMPLE_LOGS = [
    {"timestamp": "2026-12-02T10:00:01Z", "service": "checkout-api", "level": "ERROR", "message": "DB connection timeout for order 88123"},
    {"timestamp": "2026-12-02T10:00:05Z", "service": "checkout-api", "level": "ERROR", "message": "DB connection timeout for order 88129"},
    {"timestamp": "2026-12-02T10:00:09Z", "service": "checkout-api", "level": "CRITICAL", "message": "Circuit breaker open for pg-primary"},
]

SAMPLE_METRICS = [
    {"timestamp": "2026-12-02T09:58:00Z", "service": "checkout-api", "metric": "p99_latency_ms", "value": 45.0},
    {"timestamp": "2026-12-02T09:59:00Z", "service": "checkout-api", "metric": "p99_latency_ms", "value": 48.0},
    {"timestamp": "2026-12-02T09:59:30Z", "service": "checkout-api", "metric": "p99_latency_ms", "value": 50.0},
    {"timestamp": "2026-12-02T09:59:45Z", "service": "checkout-api", "metric": "p99_latency_ms", "value": 47.0},
    {"timestamp": "2026-12-02T10:00:05Z", "service": "checkout-api", "metric": "p99_latency_ms", "value": 1850.0},
]


class SreCopilotTests(unittest.TestCase):
    def test_triage_clusters_logs_and_detects_anomaly(self) -> None:
        report = triage_incident("INC-2026-1202", SAMPLE_LOGS, SAMPLE_METRICS)
        self.assertEqual(report.primary_service, "checkout-api")
        self.assertEqual(report.severity, "SEV-1")
        self.assertEqual(report.clusters[0].count, 2)
        self.assertGreaterEqual(len(report.anomalies), 1)
        self.assertTrue(any("timeout" in h.lower() or "connection" in h.lower() for h in report.hypotheses))

    def test_hitl_approval_gate_transitions(self) -> None:
        report = triage_incident("INC-42", SAMPLE_LOGS, SAMPLE_METRICS)
        draft = draft_postmortem(report)
        self.assertEqual(draft.status, PostmortemStatus.PENDING_REVIEW)

        with self.assertRaises(ValueError):
            approve_postmortem(draft, reviewer="  ")

        approved = approve_postmortem(draft, reviewer="naza-sre")
        self.assertEqual(approved.status, PostmortemStatus.APPROVED)
        self.assertIn("APPROVED by naza-sre", approved.markdown)

        rejected = reject_postmortem(draft, reviewer="naza-sre", reason="Needs trace ID")
        self.assertEqual(rejected.status, PostmortemStatus.REJECTED)

    def test_mcp_stdio_rpc_flow(self) -> None:
        list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(len(list_resp["result"]["tools"]), 3)

        draft_resp = handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "draft_postmortem",
                    "arguments": {"incident_id": "INC-MCP-1", "logs": SAMPLE_LOGS, "metrics": SAMPLE_METRICS},
                },
            }
        )
        draft_data = json.loads(draft_resp["result"]["content"][0]["text"])
        self.assertEqual(draft_data["status"], "PENDING_REVIEW")

        approve_resp = handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "approve_postmortem",
                    "arguments": {"incident_id": "INC-MCP-1", "reviewer": "oncall-lead"},
                },
            }
        )
        approved_data = json.loads(approve_resp["result"]["content"][0]["text"])
        self.assertEqual(approved_data["status"], "APPROVED")


if __name__ == "__main__":
    unittest.main()
