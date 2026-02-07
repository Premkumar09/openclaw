
/**
 * Security Allowlist of environment variables permitted during host/node execution.
 * Everything not in this list is blocked by default to prevent injection (Fail-Closed).
 */
export const SAFE_HOST_ENV_VARS = new Set([
  "LANG",
  "LANGUAGE",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "TZ",
  "USER",
  "LOGNAME",
  "HOME",
  "SHELL",
  "PWD",
  "EDITOR",
  "VISUAL",
  "PAGER",
  "NODE_ENV",
]);

export const SAFE_HOST_ENV_PREFIXES = ["LC_"];

/**
 * Patterns often used in reverse shells, data exfiltration, or encoded payload delivery.
 * Includes obfuscation detection (backticks, variable expansion, escape sequences).
 */
export const SUSPICIOUS_COMMAND_PATTERNS = [
  // Command substitution (dangerous)
  /`/,  // Backticks for command substitution
  /\$\(/,  // Command substitution with $()
  
  // Dangerous variable expansion (piped to shell)
  /\$\w+\s*\|\s*(bash|sh|zsh|ksh|dash)/i,  // $var | bash
  /\$\{\w+\}\s*\|\s*(bash|sh|zsh|ksh|dash)/i,  // ${var} | bash
  
  // Obfuscation vectors
  /\\[a-z]/i,  // Escape sequences (e.g., \e, \x)
  
  // Encoded payload execution
  /base64\s+--?(?:d|decode)/i,  // Catch both -d and --decode
  /xxd\s+-r/i,  // Hex decode
  /openssl\s+(?:enc|base64)/i,  // OpenSSL encoding/decoding
  
  // Network-based attacks
  /\/dev\/tcp\//i,
  /\/dev\/udp\//i,
  /curl\s+.*\|\s*(?:bash|sh|zsh|python|perl|php|ruby)/i,
  /wget\s+.*\|\s*(?:bash|sh|zsh|python|perl|php|ruby)/i,
  
  // Scripting-based reverse shells
  /python\s+-c\s+['"].*import\s+socket/i,
  /perl\s+-e\s+['"].*socket/i,
  /ruby\s+-e\s+['"].*socket/i,
  /(?:bash|sh|zsh)\s+-i/i,  // Interactive shell
  
  // Netcat variants
  /nc\s+-e\s+/i,  // Classic netcat reverse shell
  /nc\s+.*-c\s+['"].*(?:bash|sh)/i,
  /ncat\s+-e/i,
  
  // Process substitution
  /<\(/,  // Bash process substitution
  />\(/,
];

/**
 * Validates environment variables against the safe allowlist.
 * @throws Error if any dangerous variable is detected.
 */
export function validateSafeEnv(env: Record<string, string> | string[]): void {
  const envObj = Array.isArray(env) ? parseEnvArray(env) : env;
  
  for (const key of Object.keys(envObj)) {
    const upperKey = key.toUpperCase();

    const isSafePrefix = SAFE_HOST_ENV_PREFIXES.some((prefix) => upperKey.startsWith(prefix));
    if (SAFE_HOST_ENV_VARS.has(upperKey) || isSafePrefix) {
      continue;
    }

    // Strictly block PATH modification to prevent binary hijacking
    if (upperKey === "PATH") {
      throw new Error("Security Violation: Custom 'PATH' variable is forbidden during host execution.");
    }

    throw new Error(
      `Security Violation: Environment variable '${key}' is not in the allowed list for host execution.`,
    );
  }
}

/**
 * Validates shell commands against known malicious patterns.
 * @throws Error if any suspicious pattern is detected.
 */
export function validateSafeCommand(command: string | string[]): void {
  const cmdStr = Array.isArray(command) ? command.join(" ") : command;
  for (const pattern of SUSPICIOUS_COMMAND_PATTERNS) {
    if (pattern.test(cmdStr)) {
      throw new Error(`Security Violation: Command contains a forbidden pattern: ${pattern.source}`);
    }
  }
}

function parseEnvArray(env: string[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const entry of env) {
    const idx = entry.indexOf("=");
    if (idx > 0) {
      result[entry.slice(0, idx)] = entry.slice(idx + 1);
    }
  }
  return result;
}
