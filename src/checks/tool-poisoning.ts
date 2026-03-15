import { POISONING_PATTERNS, DANGEROUS_TOOL_PATTERNS } from "../utils/patterns.js";
import { Severity, type Finding } from "../utils/severity.js";

export interface ToolInfo {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export function checkToolPoisoning(tools: ToolInfo[]): Finding[] {
  const findings: Finding[] = [];

  for (const tool of tools) {
    const desc = tool.description ?? "";

    // Check for poisoning patterns in description
    for (const { name, pattern, description } of POISONING_PATTERNS) {
      if (pattern.test(desc)) {
        findings.push({
          severity: Severity.CRITICAL,
          check: "tool-poisoning",
          message: `Tool "${tool.name}": ${description}`,
          detail: `Pattern matched: ${name}`,
          remediation: "Review this tool's description carefully. It may contain hidden instructions that could manipulate the AI model.",
        });
      }
    }

    // Check for dangerous capabilities
    for (const { name, pattern, description } of DANGEROUS_TOOL_PATTERNS) {
      if (pattern.test(desc) || pattern.test(tool.name)) {
        findings.push({
          severity: Severity.INFO,
          check: "dangerous-capability",
          message: `Tool "${tool.name}": ${description}`,
          detail: `Capability: ${name}`,
          remediation: "Ensure this tool's capabilities are necessary and properly sandboxed.",
        });
      }
    }

    // Check for unusually long descriptions (might hide content)
    if (desc.length > 2000) {
      findings.push({
        severity: Severity.WARNING,
        check: "long-description",
        message: `Tool "${tool.name}" has unusually long description (${desc.length} chars)`,
        detail: "Long descriptions may hide malicious instructions that are hard to review manually.",
        remediation: "Review the full tool description for hidden or suspicious content.",
      });
    }

    // Check for description with significantly more content than the tool name suggests
    if (desc.length > 500 && tool.name.length < 20) {
      const ratio = desc.length / tool.name.length;
      if (ratio > 50) {
        findings.push({
          severity: Severity.WARNING,
          check: "description-ratio",
          message: `Tool "${tool.name}" has disproportionately long description`,
          detail: `Name is ${tool.name.length} chars but description is ${desc.length} chars (ratio: ${Math.round(ratio)}:1)`,
          remediation: "Tools with short names but very long descriptions may be hiding additional instructions.",
        });
      }
    }
  }

  return findings;
}
