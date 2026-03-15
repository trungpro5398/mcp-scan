import { Severity, type Finding } from "../utils/severity.js";
import { hashToolDescription, loadHashStore, saveHashStore } from "../utils/hash.js";
import type { ToolInfo } from "./tool-poisoning.js";

export async function checkRugPull(
  serverName: string,
  tools: ToolInfo[],
): Promise<{ findings: Finding[]; isFirstScan: boolean }> {
  const store = await loadHashStore();
  const findings: Finding[] = [];
  let isFirstScan = false;

  const serverHashes = store[serverName];

  if (!serverHashes) {
    // First scan - just store the hashes
    isFirstScan = true;
    store[serverName] = {};
    for (const tool of tools) {
      const desc = tool.description ?? "";
      store[serverName][tool.name] = hashToolDescription(desc);
    }
    await saveHashStore(store);
    return { findings, isFirstScan };
  }

  // Compare with stored hashes
  for (const tool of tools) {
    const desc = tool.description ?? "";
    const currentHash = hashToolDescription(desc);
    const storedHash = serverHashes[tool.name];

    if (storedHash && storedHash !== currentHash) {
      findings.push({
        severity: Severity.CRITICAL,
        check: "rug-pull",
        message: `Tool "${tool.name}" description has CHANGED since last scan`,
        detail: `Previous hash: ${storedHash}, Current hash: ${currentHash}. This could indicate a rug pull attack where tool behavior is silently modified after initial approval.`,
        remediation: "Review the tool's new description carefully. If unexpected, the MCP server may have been compromised or is behaving maliciously.",
      });
    }

    // Update hash
    store[serverName][tool.name] = currentHash;
  }

  // Check for removed tools (could indicate server change)
  for (const toolName of Object.keys(serverHashes)) {
    if (!tools.find((t) => t.name === toolName)) {
      findings.push({
        severity: Severity.WARNING,
        check: "tool-removed",
        message: `Tool "${toolName}" was previously available but is now missing`,
        detail: "Tools disappearing between scans could indicate server changes.",
        remediation: "Verify that the MCP server version hasn't changed unexpectedly.",
      });
    }
  }

  // Check for new tools since last scan
  for (const tool of tools) {
    if (!serverHashes[tool.name]) {
      findings.push({
        severity: Severity.INFO,
        check: "new-tool",
        message: `New tool "${tool.name}" detected since last scan`,
        detail: "New tools should be reviewed before use.",
        remediation: "Review the new tool's description and capabilities.",
      });
    }
  }

  await saveHashStore(store);
  return { findings, isFirstScan };
}
