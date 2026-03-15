import type { McpServerConfig } from "../config/types.js";
import type { Finding } from "../utils/severity.js";
import { scanForSecrets } from "./secret-scanner.js";
import { checkPathTraversal } from "../checks/path-traversal.js";
import { checkNeighborJack } from "../checks/neighbor-jack.js";
import { checkCommandInjection } from "../checks/command-injection.js";

export function scanServerConfig(server: McpServerConfig): Finding[] {
  const findings: Finding[] = [];

  // Run all config-level checks
  findings.push(...scanForSecrets(server));
  findings.push(...checkPathTraversal(server));
  findings.push(...checkNeighborJack(server));
  findings.push(...checkCommandInjection(server));

  return findings;
}
