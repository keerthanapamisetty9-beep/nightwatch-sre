import { existsSync } from "node:fs";
import { loadEnvFile } from "node:process";

const SECRET_ENV_NAMES = [
  "SONAR_TOKEN",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "OMEGA_MODEL_API_KEY",
  "OPENAI_API_KEY",
] as const;

export function loadLocalEnv(): void {
  if (!existsSync(".env")) {
    return;
  }
  // Node's loader fills missing process env names and never prints values.
  loadEnvFile(".env");
}

function present(name: string): boolean {
  const value = process.env[name];
  return typeof value === "string" && value.trim().length > 0;
}

export function missingMonitorCredentials(): string[] {
  const missing: string[] = [];
  if (!present("SONAR_TOKEN")) {
    missing.push("SONAR_TOKEN");
  }
  if (!present("GEMINI_API_KEY") && !present("GOOGLE_API_KEY")) {
    missing.push("GEMINI_API_KEY or GOOGLE_API_KEY");
  }
  return missing;
}

export function requireMonitorCredentials(): void {
  const missing = missingMonitorCredentials();
  if (missing.length > 0) {
    throw new Error(
      `Missing required credentials: ${missing.join(", ")}. Set them in the environment or .env. Values are never logged.`,
    );
  }
}

export function secretValues(): string[] {
  const values: string[] = [];
  for (const name of SECRET_ENV_NAMES) {
    const value = process.env[name];
    if (typeof value === "string" && value.length >= 8) {
      values.push(value);
    }
  }
  return values;
}

export function redactSecrets(text: string): string {
  let redacted = text;
  for (const secret of secretValues()) {
    redacted = redacted.split(secret).join("[redacted]");
  }
  return redacted
    .replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, "Bearer [redacted]")
    .replace(/(api[_-]?key|token|secret|authorization)\s*[:=]\s*["']?[^\s"']+/gi, "$1=[redacted]");
}

export function containsSecret(text: string): boolean {
  return secretValues().some((secret) => text.includes(secret));
}
