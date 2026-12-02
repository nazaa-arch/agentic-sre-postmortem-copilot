import { NextResponse } from "next/server";
import { clusterErrorLogs, type LogEntry } from "@/lib/sre";

export async function POST(request: Request) {
  const body = (await request.json()) as { incidentId?: string; logs?: LogEntry[] };
  const clusters = clusterErrorLogs(body.logs ?? []);
  return NextResponse.json({
    incidentId: body.incidentId ?? "INC-001",
    status: "PENDING_REVIEW",
    clusters,
  });
}
