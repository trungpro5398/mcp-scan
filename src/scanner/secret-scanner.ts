import { SECRET_PATTERNS } from "../utils/patterns.js";
import { Severity, type Finding } from "../utils/severity.js";
import type { McpServerConfig } from "../config/types.js";

export function scanForSecrets(server: McpServerConfig): Finding[] {
  const findings: Finding[] = [];
  const configStr = JSON.stringify(server.rawConfig);

  // Scan the entire raw config string for secret patterns
  for (const { name, pattern, description } of SECRET_PATTERNS) {
    const match = pattern.exec(configStr);
    if (match) {
      // Mask the secret for display
      const secret = match[0];
      const masked = secret.length > 8
        ? secret.slice(0, 4) + "..." + secret.slice(-4)
        : "****";

      findings.push({
        severity: Severity.CRITICAL,
        check: "plaintext-secret",
        message: `${name}: ${description}`,
        detail: `Found: ${masked}`,
        remediation: "Move secrets to environment variables. Use $ENV_VAR_NAME syntax in config instead of hardcoded values.",
      });
    }
  }

  // Check if env vars contain secrets directly (vs referencing env vars)
  if (server.env) {
    for (const [key, value] of Object.entries(server.env)) {
      // Skip if it's a reference to another env var
      if (value.startsWith("$") || value.startsWith("%")) continue;

      for (const { name, pattern, description } of SECRET_PATTERNS) {
        if (pattern.test(value)) {
          const masked = value.length > 8
            ? value.slice(0, 4) + "..." + value.slice(-4)
            : "****";

          findings.push({
            severity: Severity.HIGH,
            check: "env-secret",
            message: `${name} in env var "${key}": ${description}`,
            detail: `Value: ${masked}`,
            remediation: `Set ${key} in your shell environment instead of the MCP config file. The config file may be committed to git.`,
          });
        }
      }

      // Check for common sensitive env var names with suspiciously short or empty values
      const sensitiveNames = /(?:key|token|secret|password|credential|auth)/i;
      if (sensitiveNames.test(key) && value.length < 3) {
        findings.push({
          severity: Severity.WARNING,
          check: "weak-secret",
          message: `Env var "${key}" appears to be a credential but has a very short value`,
          remediation: "Ensure this credential is set to a proper value.",
        });
      }
    }
  }

  // Check for args containing secrets
  if (server.args) {
    const argsStr = server.args.join(" ");
    for (const { name, pattern, description } of SECRET_PATTERNS) {
      if (pattern.test(argsStr)) {
        findings.push({
          severity: Severity.CRITICAL,
          check: "args-secret",
          message: `${name} in command args: ${description}`,
          remediation: "Pass secrets via environment variables, not command-line arguments. Args may be visible in process listings.",
        });
      }
    }
  }

  return findings;
}
