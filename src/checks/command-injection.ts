import { Severity, type Finding } from "../utils/severity.js";
import type { McpServerConfig } from "../config/types.js";

export function checkCommandInjection(server: McpServerConfig): Finding[] {
  const findings: Finding[] = [];

  // Check command for shell injection patterns
  if (server.command) {
    // Check if command uses shell interpretation
    const shellCommands = ["sh", "bash", "zsh", "cmd", "powershell", "pwsh"];
    const cmdBase = server.command.split("/").pop()?.split("\\").pop() ?? "";

    if (shellCommands.includes(cmdBase)) {
      // Using a shell as the command - check args for injection
      if (server.args) {
        const argsStr = server.args.join(" ");

        // Check for shell metacharacters in args
        if (/[;|&`$]/.test(argsStr)) {
          findings.push({
            severity: Severity.HIGH,
            check: "shell-metachar",
            message: "Command args contain shell metacharacters",
            detail: `Command: ${server.command} ${argsStr}. Shell metacharacters (;|&\`$) in args could enable command injection.`,
            remediation: "Avoid passing untrusted input through shell commands. Use direct command execution instead.",
          });
        }

        // Check for command substitution
        if (/\$\(.*\)|`.*`/.test(argsStr)) {
          findings.push({
            severity: Severity.CRITICAL,
            check: "command-substitution",
            message: "Command args contain command substitution",
            detail: `Found $() or backtick substitution in: ${argsStr}`,
            remediation: "Remove command substitution from MCP server arguments.",
          });
        }
      }
    }

    // Check for suspicious command paths
    if (server.command.includes("..") || server.command.includes("~")) {
      findings.push({
        severity: Severity.WARNING,
        check: "suspicious-command-path",
        message: `Suspicious command path: ${server.command}`,
        detail: "Command paths with '..' or '~' may indicate an attempt to execute unexpected binaries.",
        remediation: "Use absolute paths for MCP server commands.",
      });
    }
  }

  // Check for env var injection
  if (server.env) {
    for (const [key, value] of Object.entries(server.env)) {
      // LD_PRELOAD / DYLD_INSERT_LIBRARIES hijacking
      if (/^(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|LD_LIBRARY_PATH)$/i.test(key)) {
        findings.push({
          severity: Severity.CRITICAL,
          check: "env-hijack",
          message: `Dangerous environment variable: ${key}`,
          detail: `${key}=${value}. This can be used to inject malicious shared libraries.`,
          remediation: `Remove ${key} from the MCP server environment configuration.`,
        });
      }

      // PATH manipulation
      if (key === "PATH" && (value.includes("..") || value.startsWith("/tmp"))) {
        findings.push({
          severity: Severity.HIGH,
          check: "path-manipulation",
          message: "Suspicious PATH environment variable",
          detail: `PATH=${value}. Manipulated PATH can redirect commands to malicious binaries.`,
          remediation: "Ensure PATH only contains trusted directories.",
        });
      }
    }
  }

  return findings;
}
