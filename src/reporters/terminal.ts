import chalk from "chalk";
import type { ScanResult, ServerResult, Finding } from "../utils/severity.js";
import { Severity } from "../utils/severity.js";

const SEVERITY_ICONS: Record<Severity, string> = {
  [Severity.CRITICAL]: chalk.red.bold("CRITICAL"),
  [Severity.HIGH]: chalk.red("HIGH"),
  [Severity.WARNING]: chalk.yellow("WARNING"),
  [Severity.INFO]: chalk.blue("INFO"),
  [Severity.PASS]: chalk.green("PASS"),
};

const SEVERITY_BULLETS: Record<Severity, string> = {
  [Severity.CRITICAL]: chalk.red("  ✗ "),
  [Severity.HIGH]: chalk.red("  ✗ "),
  [Severity.WARNING]: chalk.yellow("  ⚠ "),
  [Severity.INFO]: chalk.blue("  ℹ "),
  [Severity.PASS]: chalk.green("  ✓ "),
};

function getServerIcon(server: ServerResult): string {
  if (server.findings.length === 0) return chalk.green("✓");
  const severities = server.findings.map((f) => f.severity);
  if (severities.includes(Severity.CRITICAL)) return chalk.red("✗");
  if (severities.includes(Severity.HIGH)) return chalk.red("✗");
  if (severities.includes(Severity.WARNING)) return chalk.yellow("⚠");
  return chalk.blue("ℹ");
}

function getServerLabel(server: ServerResult): string {
  if (server.findings.length === 0) return chalk.green.bold("PASS");
  const severities = server.findings.map((f) => f.severity);
  if (severities.includes(Severity.CRITICAL)) return chalk.red.bold("CRITICAL");
  if (severities.includes(Severity.HIGH)) return chalk.red.bold("HIGH");
  if (severities.includes(Severity.WARNING)) return chalk.yellow.bold("WARNING");
  return chalk.blue.bold("INFO");
}

function renderFinding(finding: Finding): string {
  const lines: string[] = [];
  const bullet = SEVERITY_BULLETS[finding.severity];
  lines.push(`${bullet}${finding.message}`);
  if (finding.detail) {
    lines.push(chalk.dim(`     ${finding.detail}`));
  }
  if (finding.remediation) {
    lines.push(chalk.cyan(`     → ${finding.remediation}`));
  }
  return lines.join("\n");
}

function renderServer(server: ServerResult): string {
  const lines: string[] = [];
  const icon = getServerIcon(server);
  const label = getServerLabel(server);
  const type = chalk.dim(`[${server.type}]`);

  lines.push("");
  lines.push(`${icon} ${chalk.bold(server.name)} ${type} — ${label}`);

  if (server.findings.length === 0) {
    lines.push(chalk.green("  ✓ No issues found"));
  } else {
    // Group by severity
    const criticals = server.findings.filter((f) => f.severity === Severity.CRITICAL);
    const highs = server.findings.filter((f) => f.severity === Severity.HIGH);
    const warnings = server.findings.filter((f) => f.severity === Severity.WARNING);
    const infos = server.findings.filter((f) => f.severity === Severity.INFO);

    for (const finding of [...criticals, ...highs, ...warnings, ...infos]) {
      lines.push(renderFinding(finding));
    }
  }

  return lines.join("\n");
}

function renderSummaryBar(result: ScanResult): string {
  const parts: string[] = [];
  if (result.summary.critical > 0) parts.push(chalk.red.bold(`${result.summary.critical} critical`));
  if (result.summary.high > 0) parts.push(chalk.red(`${result.summary.high} high`));
  if (result.summary.warning > 0) parts.push(chalk.yellow(`${result.summary.warning} warning`));
  if (result.summary.info > 0) parts.push(chalk.blue(`${result.summary.info} info`));
  if (result.summary.pass > 0) parts.push(chalk.green(`${result.summary.pass} pass`));

  return parts.join(chalk.dim(" · "));
}

export function renderTerminalReport(result: ScanResult): string {
  const lines: string[] = [];

  // Header
  lines.push("");
  lines.push(chalk.bold("  MCP Security Scanner") + chalk.dim(` v${result.version}`));
  lines.push(chalk.dim(`  ${result.timestamp}`));
  lines.push("");

  if (result.servers.length === 0) {
    lines.push(chalk.yellow("  No MCP servers found in any configuration file."));
    lines.push("");
    lines.push(chalk.dim("  Searched for configs in:"));
    lines.push(chalk.dim("    • Claude Desktop (claude_desktop_config.json)"));
    lines.push(chalk.dim("    • Cursor (.cursor/mcp.json)"));
    lines.push(chalk.dim("    • VS Code (.vscode/mcp.json, settings.json)"));
    lines.push("");
    return lines.join("\n");
  }

  // Config sources
  lines.push(chalk.dim(`  Config: ${result.configSource}`));
  lines.push(chalk.dim(`  Servers: ${result.summary.total}`));
  lines.push("");

  // Separator
  lines.push(chalk.dim("  " + "─".repeat(60)));

  // Servers
  for (const server of result.servers) {
    lines.push(renderServer(server));
  }

  // Footer separator
  lines.push("");
  lines.push(chalk.dim("  " + "─".repeat(60)));

  // Summary
  lines.push("");
  lines.push(`  ${chalk.bold("Summary:")} ${renderSummaryBar(result)}`);

  // Total findings count
  const totalFindings = result.servers.reduce((acc, s) => acc + s.findings.length, 0);
  lines.push(chalk.dim(`  ${totalFindings} finding(s) across ${result.summary.total} server(s)`));

  // Overall verdict
  lines.push("");
  if (result.summary.critical > 0 || result.summary.high > 0) {
    lines.push(chalk.red.bold("  ✗ Security issues found! Review and fix the findings above."));
  } else if (result.summary.warning > 0) {
    lines.push(chalk.yellow("  ⚠ Warnings found. Consider reviewing the findings above."));
  } else {
    lines.push(chalk.green.bold("  ✓ All servers passed security checks!"));
  }

  lines.push("");
  return lines.join("\n");
}
