import { parseClaudeDesktopConfig } from "./claude-desktop.js";
import { parseCursorConfig } from "./cursor.js";
import { parseVSCodeConfig } from "./vscode.js";
import type { McpConfigFile } from "./types.js";

export type { McpConfigFile, McpServerConfig } from "./types.js";

export async function discoverAllConfigs(): Promise<McpConfigFile[]> {
  const configs: McpConfigFile[] = [];

  const [claudeConfig, cursorConfigs, vscodeConfigs] = await Promise.all([
    parseClaudeDesktopConfig(),
    parseCursorConfig(),
    parseVSCodeConfig(),
  ]);

  if (claudeConfig) configs.push(claudeConfig);
  configs.push(...cursorConfigs);
  configs.push(...vscodeConfigs);

  return configs;
}
