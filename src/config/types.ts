export interface McpServerConfig {
  name: string;
  transport: "stdio" | "sse" | "streamable-http";
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  source: string; // which config file this came from
  rawConfig: Record<string, unknown>;
}

export interface McpConfigFile {
  path: string;
  source: string; // "Claude Desktop" | "Cursor" | "VS Code" | etc.
  servers: McpServerConfig[];
}
