import { discoverAllConfigs, type McpConfigFile } from "../config/index.js";
import { scanServerConfig } from "./config-scanner.js";
import { scanServerTools } from "./tool-scanner.js";
import {
  type ScanResult,
  type ServerResult,
  computeSummary,
  Severity,
} from "../utils/severity.js";

export interface ScanOptions {
  connect: boolean;
  timeout: number;
  configPaths?: string[];
}

export async function scan(options: ScanOptions): Promise<ScanResult> {
  const configs = await discoverAllConfigs();

  if (configs.length === 0) {
    return {
      version: "1.0.0",
      timestamp: new Date().toISOString(),
      configSource: "none",
      servers: [],
      summary: { total: 0, critical: 0, high: 0, warning: 0, info: 0, pass: 0 },
    };
  }

  const allServers: ServerResult[] = [];
  const configSources: string[] = [];

  for (const config of configs) {
    configSources.push(`${config.source} (${config.path})`);

    for (const server of config.servers) {
      const findings = scanServerConfig(server);

      let toolScanResult;
      if (options.connect && server.transport === "stdio") {
        toolScanResult = await scanServerTools(server, {
          timeout: options.timeout,
          skipConnect: !options.connect,
        });
        findings.push(...toolScanResult.findings);

        if (toolScanResult.connectionError) {
          findings.push({
            severity: Severity.INFO,
            check: "connection",
            message: `Could not connect to server: ${toolScanResult.connectionError}`,
            remediation: "Ensure the MCP server is properly installed and configured.",
          });
        }

        if (toolScanResult.isFirstScan) {
          findings.push({
            severity: Severity.INFO,
            check: "first-scan",
            message: `First scan: ${toolScanResult.tools.length} tool(s) recorded for future rug pull detection`,
          });
        }
      }

      // Sort findings by severity
      const severityOrder = {
        [Severity.CRITICAL]: 0,
        [Severity.HIGH]: 1,
        [Severity.WARNING]: 2,
        [Severity.INFO]: 3,
        [Severity.PASS]: 4,
      };
      findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

      allServers.push({
        name: server.name,
        type: server.transport,
        findings,
      });
    }
  }

  return {
    version: "1.0.0",
    timestamp: new Date().toISOString(),
    configSource: configSources.join(", "),
    servers: allServers,
    summary: computeSummary(allServers),
  };
}
