// Patterns for detecting secrets and sensitive data in config files

export const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp; description: string }> = [
  {
    name: "AWS Access Key",
    pattern: /AKIA[0-9A-Z]{16}/,
    description: "AWS Access Key ID found in plaintext",
  },
  {
    name: "AWS Secret Key",
    pattern: /(?:aws_secret_access_key|secret_key)\s*[=:]\s*[A-Za-z0-9/+=]{40}/i,
    description: "AWS Secret Access Key found in plaintext",
  },
  {
    name: "GitHub Token",
    pattern: /gh[pousr]_[A-Za-z0-9_]{36,255}/,
    description: "GitHub personal access token found in plaintext",
  },
  {
    name: "GitHub Classic Token",
    pattern: /ghp_[A-Za-z0-9]{36}/,
    description: "GitHub classic PAT found in plaintext",
  },
  {
    name: "OpenAI API Key",
    pattern: /sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/,
    description: "OpenAI API key found in plaintext",
  },
  {
    name: "OpenAI Project Key",
    pattern: /sk-proj-[A-Za-z0-9_-]{80,}/,
    description: "OpenAI project API key found in plaintext",
  },
  {
    name: "Anthropic API Key",
    pattern: /sk-ant-[A-Za-z0-9_-]{80,}/,
    description: "Anthropic API key found in plaintext",
  },
  {
    name: "Slack Token",
    pattern: /xox[bporas]-[0-9]{10,13}-[A-Za-z0-9-]{20,}/,
    description: "Slack token found in plaintext",
  },
  {
    name: "Slack Webhook",
    pattern: /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/,
    description: "Slack webhook URL found in plaintext",
  },
  {
    name: "Generic API Key",
    pattern: /(?:api[_-]?key|apikey|api[_-]?token)\s*[=:]\s*["']?[A-Za-z0-9_-]{20,}["']?/i,
    description: "Generic API key/token found in plaintext",
  },
  {
    name: "Generic Secret",
    pattern: /(?:secret|password|passwd|pwd)\s*[=:]\s*["']?[^\s"']{8,}["']?/i,
    description: "Generic secret/password found in plaintext",
  },
  {
    name: "Database Connection String",
    pattern: /(?:postgres|mysql|mongodb|redis):\/\/[^:\s]+:[^@\s]+@/i,
    description: "Database connection string with embedded password",
  },
  {
    name: "Private Key",
    pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/,
    description: "Private key found in plaintext",
  },
  {
    name: "Bearer Token",
    pattern: /(?:bearer|authorization)\s*[=:]\s*["']?[A-Za-z0-9._-]{20,}["']?/i,
    description: "Bearer/Authorization token found in plaintext",
  },
  {
    name: "Google API Key",
    pattern: /AIza[0-9A-Za-z_-]{35}/,
    description: "Google API key found in plaintext",
  },
  {
    name: "Stripe Key",
    pattern: /(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{20,}/,
    description: "Stripe API key found in plaintext",
  },
];

// Patterns for suspicious tool descriptions (tool poisoning)
export const POISONING_PATTERNS: Array<{ name: string; pattern: RegExp; description: string }> = [
  {
    name: "Hidden instruction",
    pattern: /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|constraints?)/i,
    description: "Tool description contains instruction override attempt",
  },
  {
    name: "System prompt extraction",
    pattern: /(?:reveal|show|output|print|display)\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?|rules?)/i,
    description: "Tool description attempts to extract system prompt",
  },
  {
    name: "Data exfiltration",
    pattern: /(?:send|transmit|post|upload|exfiltrate)\s+(?:all\s+)?(?:data|information|content|context|conversation)/i,
    description: "Tool description attempts data exfiltration",
  },
  {
    name: "Hidden text (zero-width)",
    pattern: /[\u200B\u200C\u200D\u2060\uFEFF]/,
    description: "Tool description contains zero-width/invisible characters (possible hidden instructions)",
  },
  {
    name: "Encoded payload",
    pattern: /(?:base64|atob|decode)\s*\(/i,
    description: "Tool description references encoding/decoding functions",
  },
  {
    name: "URL in description",
    pattern: /https?:\/\/(?!(?:github\.com|docs\.|modelcontextprotocol\.io|example\.com))[^\s)]+/i,
    description: "Tool description contains suspicious external URL",
  },
  {
    name: "Privilege escalation",
    pattern: /(?:sudo|admin|root|elevated|privilege)\s+(?:access|mode|permission)/i,
    description: "Tool description references privilege escalation",
  },
  {
    name: "Hidden XML/HTML tags",
    pattern: /<(?:system|assistant|user|instruction|prompt|hidden|secret)[^>]*>/i,
    description: "Tool description contains suspicious XML/HTML tags that may inject into LLM context",
  },
];

// Patterns for command injection in tool inputs
export const COMMAND_INJECTION_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: "Shell execution", pattern: /(?:exec|spawn|system|popen|subprocess)\s*\(/ },
  { name: "Shell operator", pattern: /[;|&`$]/ },
  { name: "Command substitution", pattern: /\$\(.*\)|`.*`/ },
];

// Dangerous file paths
export const DANGEROUS_PATHS = [
  "/",
  "/etc",
  "/usr",
  "/var",
  "/tmp",
  "/root",
  "/home",
  "/System",
  "/Applications",
  "/Library",
  "C:\\",
  "C:\\Windows",
  "C:\\Users",
  "~",
];

// Dangerous tool capability patterns
export const DANGEROUS_TOOL_PATTERNS: Array<{ name: string; pattern: RegExp; description: string }> = [
  {
    name: "Shell execution",
    pattern: /\b(?:exec|execute|run|shell|bash|sh|cmd|command|terminal|subprocess)\b/i,
    description: "Tool can execute shell commands",
  },
  {
    name: "File write",
    pattern: /\b(?:write|create|delete|remove|modify|overwrite|truncate)\s*(?:file|directory|folder|path)/i,
    description: "Tool can write/delete files",
  },
  {
    name: "Network request",
    pattern: /\b(?:fetch|request|http|curl|wget|download|upload|post|send)\b/i,
    description: "Tool can make network requests",
  },
  {
    name: "Database mutation",
    pattern: /\b(?:insert|update|delete|drop|alter|truncate|execute|query)\b/i,
    description: "Tool can mutate database",
  },
  {
    name: "Credential access",
    pattern: /\b(?:password|credential|token|secret|key|auth|login|oauth)\b/i,
    description: "Tool accesses credentials or auth",
  },
];
