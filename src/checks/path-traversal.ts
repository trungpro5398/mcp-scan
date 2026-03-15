import { homedir } from "node:os";
import { resolve } from "node:path";
import { Severity, type Finding } from "../utils/severity.js";
import { DANGEROUS_PATHS } from "../utils/patterns.js";
import type { McpServerConfig } from "../config/types.js";

const HOME = homedir();

function expandPath(p: string): string {
  if (p === "~" || p.startsWith("~/")) {
    return resolve(HOME, p.slice(2));
  }
  return resolve(p);
}

function isOverlyPermissive(path: string): { dangerous: boolean; reason: string } {
  const expanded = expandPath(path);

  // Check for root or system paths
  for (const dangerous of DANGEROUS_PATHS) {
    const expandedDangerous = expandPath(dangerous);
    if (expanded === expandedDangerous) {
      return { dangerous: true, reason: `Path "${path}" grants access to system directory "${dangerous}"` };
    }
  }

  // Check if granting access to entire home directory
  if (expanded === HOME) {
    return { dangerous: true, reason: `Path "${path}" grants access to entire home directory` };
  }

  // Check for parent directory traversal in the original path
  if (path.includes("..")) {
    return { dangerous: true, reason: `Path "${path}" contains parent directory traversal (..)` };
  }

  return { dangerous: false, reason: "" };
}

export function checkPathTraversal(server: McpServerConfig): Finding[] {
  const findings: Finding[] = [];

  // Check args for file paths
  if (server.args) {
    for (const arg of server.args) {
      // Skip flags
      if (arg.startsWith("-")) continue;

      // Check if this looks like a file path
      if (arg.startsWith("/") || arg.startsWith("~") || arg.startsWith("C:\\") || arg.includes("/") || arg.includes("\\")) {
        const { dangerous, reason } = isOverlyPermissive(arg);
        if (dangerous) {
          findings.push({
            severity: Severity.CRITICAL,
            check: "path-traversal",
            message: reason,
            detail: `Server "${server.name}" has access to: ${arg}`,
            remediation: "Restrict file access to specific subdirectories. Use the most narrow path possible.",
          });
        }
      }
    }

    // Check for filesystem server without path restrictions
    const isFilesystemServer =
      server.command?.includes("filesystem") ||
      server.args.some((a) => a.includes("filesystem"));

    if (isFilesystemServer && server.args.length <= 2) {
      // filesystem server with very few args might not have path restrictions
      const hasPathArg = server.args.some(
        (a) => a.startsWith("/") || a.startsWith("~") || a.startsWith("C:\\")
      );
      if (!hasPathArg) {
        findings.push({
          severity: Severity.HIGH,
          check: "no-path-restriction",
          message: "Filesystem server may not have path restrictions configured",
          detail: `Args: ${server.args.join(" ")}`,
          remediation: "Always specify allowed directories when configuring filesystem MCP servers.",
        });
      }
    }
  }

  // Check for writable access patterns in config
  const configStr = JSON.stringify(server.rawConfig).toLowerCase();
  if (configStr.includes('"write"') || configStr.includes('"readwrite"') || configStr.includes('"rw"')) {
    // Check if writable to sensitive paths
    if (server.args) {
      for (const arg of server.args) {
        if (arg.startsWith("/") || arg.startsWith("~")) {
          const expanded = expandPath(arg);
          if (expanded === HOME || expanded === "/") {
            findings.push({
              severity: Severity.CRITICAL,
              check: "writable-sensitive-path",
              message: `Server has write access to sensitive path: ${arg}`,
              remediation: "Restrict write access to specific project directories only.",
            });
          }
        }
      }
    }
  }

  return findings;
}
