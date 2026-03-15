import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { homedir, platform } from "node:os";
import type { McpConfigFile, McpServerConfig } from "./types.js";

function getConfigPath(): string {
  const home = homedir();
  switch (platform()) {
    case "darwin":
      return join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
    case "win32":
      return join(process.env.APPDATA || join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json");
    case "linux":
      return join(home, ".config", "Claude", "claude_desktop_config.json");
    default:
      return join(home, ".config", "Claude", "claude_desktop_config.json");
  }
}

export async function parseClaudeDesktopConfig(): Promise<McpConfigFile | null> {
  const configPath = getConfigPath();
  try {
    const raw = await readFile(configPath, "utf-8");
    const config = JSON.parse(raw) as Record<string, unknown>;
    const mcpServers = (config.mcpServers ?? config.mcp_servers ?? {}) as Record<string, Record<string, unknown>>;

    const servers: McpServerConfig[] = Object.entries(mcpServers).map(([name, serverConfig]) => {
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
        source: "Claude Desktop",
        rawConfig: serverConfig,
      };
    });

    return {
      path: configPath,
      source: "Claude Desktop",
      servers,
    };
  } catch {
    return null;
  }
}
