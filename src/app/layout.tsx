import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Agentic SRE Alert Triage & Postmortem Copilot",
  description: "Correlate logs and metrics via MCP and draft blameless postmortems with HITL approval.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", margin: 0, background: "#090d16", color: "#e2e8f0" }}>
        {children}
      </body>
    </html>
  );
}
