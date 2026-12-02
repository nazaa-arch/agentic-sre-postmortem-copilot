export interface LogEntry {
  timestamp: string;
  service: string;
  level: string;
  message: string;
}

export interface AlertCluster {
  service: string;
  severity: string;
  fingerprint: string;
  count: number;
}

export function clusterErrorLogs(logs: LogEntry[]): AlertCluster[] {
  const map = new Map<string, AlertCluster>();
  for (const log of logs) {
    if (!["ERROR", "CRITICAL", "FATAL", "WARN"].includes(log.level.toUpperCase())) continue;
    const fp = log.message.replace(/\b[0-9a-f]{8,}\b/gi, "<hex>").replace(/\b\d+\b/g, "<n>");
    const key = `${log.service}:${log.level}:${fp}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      map.set(key, { service: log.service, severity: log.level.toUpperCase(), fingerprint: fp, count: 1 });
    }
  }
  return Array.from(map.values()).sort((a, b) => b.count - a.count);
}
