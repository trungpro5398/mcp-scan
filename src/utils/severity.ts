export enum Severity {
  CRITICAL = "critical",
  HIGH = "high",
  WARNING = "warning",
  INFO = "info",
  PASS = "pass",
}

export interface Finding {
  severity: Severity;
  check: string;
  message: string;
  detail?: string;
  remediation?: string;
}

export interface ServerResult {
  name: string;
  type: "stdio" | "sse" | "streamable-http" | "unknown";
  findings: Finding[];
}

export interface ScanResult {
  version: string;
  timestamp: string;
  configSource: string;
  servers: ServerResult[];
  summary: {
    total: number;
    critical: number;
    high: number;
    warning: number;
    info: number;
    pass: number;
  };
}

export function computeSummary(servers: ServerResult[]): ScanResult["summary"] {
  const summary = { total: servers.length, critical: 0, high: 0, warning: 0, info: 0, pass: 0 };
  for (const server of servers) {
    if (server.findings.length === 0) {
      summary.pass++;
      continue;
    }
    const severities = server.findings.map((f) => f.severity);
    if (severities.includes(Severity.CRITICAL)) summary.critical++;
    else if (severities.includes(Severity.HIGH)) summary.high++;
    else if (severities.includes(Severity.WARNING)) summary.warning++;
    else if (severities.includes(Severity.INFO)) summary.info++;
    else summary.pass++;
  }
  return summary;
}
