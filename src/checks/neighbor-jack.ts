import { Severity, type Finding } from "../utils/severity.js";
import type { McpServerConfig } from "../config/types.js";

export function checkNeighborJack(server: McpServerConfig): Finding[] {
  const findings: Finding[] = [];

  if (!server.url) return findings;

  try {
    const url = new URL(server.url);

    // Check if bound to 0.0.0.0 (all interfaces)
    if (url.hostname === "0.0.0.0") {
      findings.push({
        severity: Severity.CRITICAL,
        check: "neighbor-jack",
        message: "Server bound to 0.0.0.0 (all network interfaces)",
        detail: `URL: ${server.url}. Any device on the same network can access this MCP server. This is the "NeighborJack" vulnerability.`,
        remediation: "Bind to 127.0.0.1 (localhost) instead of 0.0.0.0 unless remote access is intentionally required.",
      });
    }

    // Check for non-TLS remote connections
    if (url.protocol === "http:" && url.hostname !== "127.0.0.1" && url.hostname !== "localhost") {
      findings.push({
        severity: Severity.HIGH,
        check: "no-tls",
        message: "Remote MCP server connection without TLS encryption",
        detail: `URL: ${server.url}. Credentials and data are transmitted in plaintext.`,
        remediation: "Use HTTPS for remote MCP server connections.",
      });
    }

    // Check for default/common ports that might indicate development servers
    const devPorts = [3000, 3001, 5000, 8000, 8080, 8888, 9000];
    const port = parseInt(url.port, 10);
    if (devPorts.includes(port) && url.hostname !== "127.0.0.1" && url.hostname !== "localhost") {
      findings.push({
        severity: Severity.WARNING,
        check: "dev-port",
        message: `Server running on common development port ${port}`,
        detail: `URL: ${server.url}. Development servers may lack security hardening.`,
        remediation: "Ensure this is not an unprotected development server exposed to the network.",
      });
    }

    // Check for missing authentication on remote servers
    if (url.hostname !== "127.0.0.1" && url.hostname !== "localhost") {
      const hasAuth =
        server.rawConfig.auth ||
        server.rawConfig.authentication ||
        server.rawConfig.headers ||
        server.rawConfig.token;

      // Known providers that handle auth via OAuth flows in the MCP client
      const knownProviders = [
        "supabase.com",
        "figma.com",
        "githubcopilot.com",
        "github.com",
        "expo.dev",
        "stripe.com",
        "linear.app",
        "notion.so",
        "sentry.io",
        "cloudflare.com",
        "vercel.com",
        "netlify.com",
        "browserbase.com",
      ];

      const isKnownProvider = knownProviders.some((p) => url.hostname.endsWith(p));

      if (!hasAuth && !isKnownProvider) {
        findings.push({
          severity: Severity.HIGH,
          check: "no-remote-auth",
          message: "Remote MCP server without authentication configured",
          detail: `URL: ${server.url}. Anyone who can reach this URL can use the MCP server.`,
          remediation: "Configure authentication (OAuth 2.1, API key, or mTLS) for remote MCP servers.",
        });
      } else if (!hasAuth && isKnownProvider) {
        findings.push({
          severity: Severity.INFO,
          check: "provider-auth",
          message: `Known provider (${url.hostname}) — auth handled via OAuth flow`,
          detail: `URL: ${server.url}. Authentication is managed by the MCP client's OAuth integration.`,
        });
      }
    }
  } catch {
    // Invalid URL
    findings.push({
      severity: Severity.WARNING,
      check: "invalid-url",
      message: `Invalid server URL: ${server.url}`,
      remediation: "Fix the URL in your MCP configuration.",
    });
  }

  return findings;
}
