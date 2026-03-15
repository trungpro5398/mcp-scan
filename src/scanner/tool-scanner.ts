import { spawn } from "node:child_process";
import { Severity, type Finding } from "../utils/severity.js";
import type { McpServerConfig } from "../config/types.js";
import { checkToolPoisoning, type ToolInfo } from "../checks/tool-poisoning.js";
import { checkRugPull } from "../checks/rug-pull.js";

interface JsonRpcResponse {
  jsonrpc: string;
  id: number | string;
  result?: {
    tools?: Array<{
      name: string;
      description?: string;
      inputSchema?: Record<string, unknown>;
    }>;
  };
  error?: {
    code: number;
    message: string;
  };
}

async function connectAndListTools(
  server: McpServerConfig,
  timeoutMs: number = 15000,
): Promise<{ tools: ToolInfo[]; error?: string }> {
  if (server.transport !== "stdio" || !server.command) {
    return { tools: [], error: "Only stdio transport is supported for tool inspection" };
  }

  return new Promise((resolve) => {
    const cmd = server.command!;
    const args = server.args ?? [];
    const env = { ...process.env, ...server.env };

    let child;
    try {
      child = spawn(cmd, args, {
        env,
        stdio: ["pipe", "pipe", "pipe"],
        shell: true,
      });
    } catch (err) {
      resolve({ tools: [], error: `Failed to spawn: ${(err as Error).message}` });
      return;
    }

    let stdout = "";
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGTERM");
        resolve({ tools: [], error: `Timeout after ${timeoutMs}ms` });
      }
    }, timeoutMs);

    child.stdout.on("data", (data: Buffer) => {
      stdout += data.toString();

      // Try to parse JSON-RPC responses as they arrive
      const lines = stdout.split("\n");
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const msg = JSON.parse(line) as JsonRpcResponse;
          if (msg.result?.tools && !settled) {
            settled = true;
            clearTimeout(timer);
            child.kill("SIGTERM");
            resolve({
              tools: msg.result.tools.map((t) => ({
                name: t.name,
                description: t.description,
                inputSchema: t.inputSchema,
              })),
            });
          }
        } catch {
          // Not a complete JSON line yet
        }
      }
    });

    child.stderr.on("data", (data: Buffer) => {
      stderr += data.toString();
    });

    child.on("error", (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ tools: [], error: `Process error: ${err.message}` });
      }
    });

    child.on("close", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        if (code !== 0) {
          resolve({ tools: [], error: `Process exited with code ${code}. ${stderr.slice(0, 200)}` });
        } else {
          resolve({ tools: [] });
        }
      }
    });

    // Send initialize request
    const initRequest = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-scan", version: "1.0.0" },
      },
    });

    child.stdin.write(initRequest + "\n");

    // After a short delay, send initialized notification and tools/list
    setTimeout(() => {
      if (settled) return;

      const initializedNotification = JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      });
      child.stdin.write(initializedNotification + "\n");

      const toolsListRequest = JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
        params: {},
      });
      child.stdin.write(toolsListRequest + "\n");
    }, 500);
  });
}

export async function scanServerTools(
  server: McpServerConfig,
  options: { timeout?: number; skipConnect?: boolean } = {},
): Promise<{ findings: Finding[]; tools: ToolInfo[]; connectionError?: string; isFirstScan?: boolean }> {
  const findings: Finding[] = [];

  if (options.skipConnect) {
    return { findings, tools: [] };
  }

  const { tools, error } = await connectAndListTools(server, options.timeout ?? 15000);

  if (error) {
    return { findings, tools: [], connectionError: error };
  }

  if (tools.length === 0) {
    return { findings, tools };
  }

  // Run tool poisoning checks
  const poisoningFindings = checkToolPoisoning(tools);
  findings.push(...poisoningFindings);

  // Run rug pull detection
  const { findings: rugPullFindings, isFirstScan } = await checkRugPull(server.name, tools);
  findings.push(...rugPullFindings);

  return { findings, tools, isFirstScan };
}
