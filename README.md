<p align="center">
  <h1 align="center">mcp-scan</h1>
  <p align="center">
    <strong>Security scanner for MCP servers. Find vulnerabilities before attackers do.</strong>
  </p>
  <p align="center">
    <a href="#install">Install</a> &bull;
    <a href="#what-it-checks">Checks</a> &bull;
    <a href="#usage">Usage</a> &bull;
    <a href="#ci-integration">CI</a> &bull;
    <a href="#why">Why</a>
  </p>
</p>

---

> **53% of MCP servers rely on insecure static secrets.** Only 8.5% use OAuth.
> 82% are vulnerable to path traversal. 43% have unsafe shell calls.
> &mdash; [Astrix Security Research, 2025](https://astrix.security/learn/blog/state-of-mcp-server-security-2025/)

**mcp-scan** automatically finds security issues in your MCP (Model Context Protocol) server configurations. One command, zero setup.

```bash
npx mcp-scan
```

It scans Claude Desktop, Cursor, and VS Code configs to detect:

- Plaintext secrets (API keys, tokens, passwords)
- Path traversal & overly permissive file access
- Tool description poisoning (hidden LLM instructions)
- Rug pull attacks (silent tool behavior changes)
- NeighborJack (servers bound to 0.0.0.0)
- Command injection vectors
- Missing authentication on remote servers
- Dangerous environment variable injection

## Install

**Zero install (recommended):**
```bash
npx mcp-scan
```

**Global install:**
```bash
npm install -g mcp-scan
mcp-scan
```

Requires Node.js 18+.

## What It Checks

### Config-Level Checks (instant, no server connection needed)

| Check | Severity | Description |
|-------|----------|-------------|
| `plaintext-secret` | CRITICAL | API keys, tokens, passwords hardcoded in config |
| `env-secret` | HIGH | Secrets in env var values instead of referencing shell env |
| `args-secret` | CRITICAL | Secrets passed as command-line arguments |
| `path-traversal` | CRITICAL | Access to system directories (/, ~, /etc) |
| `no-path-restriction` | HIGH | Filesystem server without path restrictions |
| `writable-sensitive-path` | CRITICAL | Write access to home dir or root |
| `neighbor-jack` | CRITICAL | Server bound to 0.0.0.0 (network-exposed) |
| `no-tls` | HIGH | Remote server without HTTPS |
| `no-remote-auth` | HIGH | Remote server without authentication |
| `shell-metachar` | HIGH | Shell metacharacters in command args |
| `command-substitution` | CRITICAL | $() or backtick substitution in args |
| `env-hijack` | CRITICAL | LD_PRELOAD/DYLD_INSERT_LIBRARIES injection |

### Tool-Level Checks (connects to stdio servers)

| Check | Severity | Description |
|-------|----------|-------------|
| `tool-poisoning` | CRITICAL | Hidden instructions in tool descriptions |
| `rug-pull` | CRITICAL | Tool description changed since last scan |
| `dangerous-capability` | INFO | Tool has shell exec, file write, or network access |
| `long-description` | WARNING | Unusually long description (may hide content) |
| `tool-removed` | WARNING | Tool disappeared since last scan |
| `new-tool` | INFO | New tool detected since last scan |

## Usage

```bash
# Scan all configs (Claude Desktop, Cursor, VS Code)
npx mcp-scan

# Config-only scan (fast, no server connections)
npx mcp-scan --no-connect

# JSON output (for automation)
npx mcp-scan --json

# Markdown output (for GitHub issues/PRs)
npx mcp-scan --markdown

# CI mode (exit code 1 if critical/high findings)
npx mcp-scan --ci

# Custom timeout for server connections
npx mcp-scan --timeout 30000
```

## CI Integration

Add to your CI pipeline to catch MCP security issues automatically:

```yaml
# .github/workflows/mcp-security.yml
name: MCP Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: npx mcp-scan --ci --no-connect
```

## How Rug Pull Detection Works

On first scan, `mcp-scan` records SHA-256 hashes of every tool description in `~/.mcp-scan/tool-hashes.json`. On subsequent scans, it compares current descriptions against stored hashes. If a tool's description changes silently (a [rug pull attack](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)), you get a CRITICAL alert.

## Why

MCP is becoming the standard protocol for AI agents to connect with tools. Anthropic, OpenAI, Google, and Microsoft have all adopted it. But security hasn't kept pace:

- **Tool Poisoning**: Malicious instructions hidden in tool descriptions manipulate the AI
- **Rug Pulls**: Tool behavior silently changes after you approve it
- **NeighborJack**: Servers bound to 0.0.0.0 are accessible to anyone on your network
- **Plaintext Secrets**: 53% of MCP servers use hardcoded API keys
- **Command Injection**: 43% of servers have unsafe shell calls
- **Path Traversal**: 82% allow reading files outside intended directories

`mcp-scan` finds these issues before they become breaches.

## Supported Configs

| Client | Config Path |
|--------|------------|
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) |
| Cursor | `~/.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json`, `settings.json` with `mcp.servers` |

## Contributing

Contributions welcome! Areas where help is needed:

- Additional security checks
- Support for more MCP clients (Windsurf, Zed, etc.)
- Supply chain scanning (npm/PyPI vulnerability checks)
- Remote server scanning (Streamable HTTP transport)
- Better tool poisoning detection patterns

## License

MIT
