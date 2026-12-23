import { closeSync, fsyncSync, mkdirSync, openSync, writeSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { scrubText } from "./scrub.js";

export const DEFAULT_RUN_LOG_PATH = resolve("runs", "autopilot", "autopilot.jsonl");

export type RunLogEventType =
  | "boot"
  | "recovered"
  | "heartbeat"
  | "session_started"
  | "session_completed"
  | "cycle_started"
  | "cycle_succeeded"
  | "cycle_failed"
  | "cycle_timeout"
  | "incident"
  | "investigation_started"
  | "investigation_completed"
  | "investigation_failed"
  | "report"
  | "blocked"
  | "shutdown"
  | "error";

export interface RunLogEvent {
  readonly type: RunLogEventType;
  readonly sessionId?: string | null;
  readonly [key: string]: unknown;
}

/**
 * Append-only JSONL log for unattended runs. Every line is secret-redacted and flushed to disk before
 * `append` returns, so a SIGKILL or power loss loses at most the line being written.
 */
export class RunLog {
  constructor(
    readonly path: string = DEFAULT_RUN_LOG_PATH,
    private readonly clock: () => string = () => new Date().toISOString(),
  ) {}

  static inRunsDir(runsDir: string, clock?: () => string): RunLog {
    return new RunLog(join(runsDir, "autopilot", "autopilot.jsonl"), clock);
  }

  append(event: RunLogEvent): void {
    const line = `${scrubText(JSON.stringify({ ts: this.clock(), pid: process.pid, sessionId: null, ...event }))}\n`;
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    const fd = openSync(this.path, "a", 0o600);
    try {
      writeSync(fd, line);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  /** Never lets a logging failure take the server down; the failure goes to stderr instead. */
  safeAppend(event: RunLogEvent): void {
    try {
      this.append(event);
    } catch (error) {
      console.error(`[nightwatch] run log write failed: ${scrubText(error instanceof Error ? error.message : String(error))}`);
    }
  }
}
