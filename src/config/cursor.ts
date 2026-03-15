import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { homedir, platform } from "node:os";
import type { McpConfigFile, McpServerConfig } from "./types.js";

function getConfigPaths(): string[] {
  const home = homedir();
  const paths: string[] = [];

  // Global Cursor config
  switch (platform()) {
    case "darwin":
      paths.push(join(home, ".cursor", "mcp.json"));
      paths.push(join(home, "Library", "Application Support", "Cursor", "User", "globalStorage", "cursor.mcp", "mcp.json"));
      break;
    case "win32":
      paths.push(join(home, ".cursor", "mcp.json"));
      paths.push(join(process.env.APPDATA || join(home, "AppData", "Roaming"), "Cursor", "User", "globalStorage", "cursor.mcp", "mcp.json"));
      break;
    case "linux":
      paths.push(join(home, ".cursor", "mcp.json"));
      paths.push(join(home, ".config", "Cursor", "User", "globalStorage", "cursor.mcp", "mcp.json"));
      break;
  }

  // Project-level config
  paths.push(join(process.cwd(), ".cursor", "mcp.json"));

  return paths;
}

function parseServers(raw: string, configPath: string): McpServerConfig[] {
  const config = JSON.parse(raw) as Record<string, unknown>;
  const mcpServers = (config.mcpServers ?? {}) as Record<string, Record<string, unknown>>;

  return Object.entries(mcpServers).map(([name, serverConfig]) => {
    const hasUrl = typeof serverConfig.url === "string";
    const hasCommand = typeof serverConfig.command === "string";

    let transport: McpServerConfig["transport"] = "stdio";
    if (hasUrl) {
      transport = (serverConfig.url as string).includes("/sse") ? "sse" : "streamable-http";
    }

    return {
      name,
      transport,
      command: hasCommand ? (serverConfig.command as string) : undefined,
      args: Array.isArray(serverConfig.args) ? (serverConfig.args as string[]) : undefined,
      env: serverConfig.env as Record<string, string> | undefined,
      url: hasUrl ? (serverConfig.url as string) : undefined,
      source: `Cursor (${configPath})`,
      rawConfig: serverConfig,
    };
  });
}

export async function parseCursorConfig(): Promise<McpConfigFile[]> {
  const configs: McpConfigFile[] = [];

  for (const configPath of getConfigPaths()) {
    try {
      const raw = await readFile(configPath, "utf-8");
      const servers = parseServers(raw, configPath);
      if (servers.length > 0) {
        configs.push({ path: configPath, source: "Cursor", servers });
      }
    } catch {
      // Config file doesn't exist, skip
    }
  }

  return configs;
}
