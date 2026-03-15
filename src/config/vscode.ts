import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { homedir, platform } from "node:os";
import type { McpConfigFile, McpServerConfig } from "./types.js";

function getConfigPaths(): string[] {
  const home = homedir();
  const paths: string[] = [];

  // VS Code settings.json
  switch (platform()) {
    case "darwin":
      paths.push(join(home, "Library", "Application Support", "Code", "User", "settings.json"));
      break;
    case "win32":
      paths.push(join(process.env.APPDATA || join(home, "AppData", "Roaming"), "Code", "User", "settings.json"));
      break;
    case "linux":
      paths.push(join(home, ".config", "Code", "User", "settings.json"));
      break;
  }

  // Project-level .vscode/mcp.json
  paths.push(join(process.cwd(), ".vscode", "mcp.json"));
  // Project-level .vscode/settings.json
  paths.push(join(process.cwd(), ".vscode", "settings.json"));

  return paths;
}

function extractMcpServers(config: Record<string, unknown>): Record<string, Record<string, unknown>> {
  // VS Code uses "mcp.servers" or "mcp" > "servers" in settings.json
  if (config["mcp.servers"]) {
    return config["mcp.servers"] as Record<string, Record<string, unknown>>;
  }
  if (config.mcp && typeof config.mcp === "object") {
    const mcp = config.mcp as Record<string, unknown>;
    if (mcp.servers) {
      return mcp.servers as Record<string, Record<string, unknown>>;
    }
  }
  // Direct mcp.json format: { "servers": { ... } }
  if (config.servers && typeof config.servers === "object") {
    return config.servers as Record<string, Record<string, unknown>>;
  }
  return {};
}

export async function parseVSCodeConfig(): Promise<McpConfigFile[]> {
  const configs: McpConfigFile[] = [];

  for (const configPath of getConfigPaths()) {
    try {
      const raw = await readFile(configPath, "utf-8");
      // Handle JSON with comments (JSONC) - strip single-line comments
      const cleaned = raw.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
      const config = JSON.parse(cleaned) as Record<string, unknown>;
      const mcpServers = extractMcpServers(config);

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
          source: `VS Code (${configPath})`,
          rawConfig: serverConfig,
        };
      });

      if (servers.length > 0) {
        configs.push({ path: configPath, source: "VS Code", servers });
      }
    } catch {
      // Config file doesn't exist or parse error, skip
    }
  }

  return configs;
}
