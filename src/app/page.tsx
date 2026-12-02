"use client";

import { useMemo, useState } from "react";
import { clusterErrorLogs, type LogEntry } from "@/lib/sre";

const SAMPLE_LOGS: LogEntry[] = [
  { timestamp: "2026-12-02T10:01:00Z", service: "checkout-api", level: "ERROR", message: "Upstream payment timeout after 5000ms for order 10293" },
  { timestamp: "2026-12-02T10:01:04Z", service: "checkout-api", level: "ERROR", message: "Upstream payment timeout after 5000ms for order 10294" },
  { timestamp: "2026-12-02T10:01:12Z", service: "auth-gateway", level: "WARN", message: "Redis pool utilization at 92%" },
];

export default function HomePage() {
  const [status, setStatus] = useState<"PENDING_REVIEW" | "APPROVED" | "REJECTED">("PENDING_REVIEW");
  const [reviewer, setReviewer] = useState("oncall-sre@company.local");
  const clusters = useMemo(() => clusterErrorLogs(SAMPLE_LOGS), []);

  return (
    <main style={{ maxWidth: 960, margin: "2rem auto", padding: "0 1rem" }}>
      <h1>Agentic SRE Alert Triage &amp; Postmortem Copilot</h1>
      <p style={{ color: "#94a3b8" }}>
        Status: <strong>{status}</strong> — Human-in-the-loop sign-off required before publishing.
      </p>
      <section style={{ background: "#111827", padding: "1rem", borderRadius: 8, marginBottom: "1rem" }}>
        <h2 style={{ marginTop: 0 }}>Clustered Alerts</h2>
        <ul>
          {clusters.map((c, idx) => (
            <li key={idx}>
              <strong>[{c.service} / {c.severity}]</strong> x{c.count} — <code>{c.fingerprint}</code>
            </li>
          ))}
        </ul>
      </section>
      <section style={{ display: "flex", gap: "0.75rem", alignItems: "center" }}>
        <input value={reviewer} onChange={(e) => setReviewer(e.target.value)} style={{ padding: "0.4rem" }} />
        <button onClick={() => setStatus("APPROVED")}>Approve Postmortem</button>
        <button onClick={() => setStatus("REJECTED")}>Reject Draft</button>
      </section>
    </main>
  );
}
