import { createHash } from "node:crypto";
import type { JsonValue, ToolDefinition, ToolExecutionContext, TraceEvent, TraceSink } from "@future-agi/omega-core";
import { compareCodeUnits } from "./compare.js";
import { runsPath } from "./run-paths.js";
import { assertConsistentSonarSnapshot } from "./sonar-tools.js";

export const NIGHTWATCH_PROJECT_KEY = "keerthanapamisetty9-beep_nightwatch-sre";
export const MODEL_STREAM_INTERRUPTED_CODE = "MODEL_STREAM_INTERRUPTED";
export const MONITOR_RECOVERY_NOTICE =
  "NightWatch recovered this monitor from verified Sonar tool snapshots after an interrupted model stream. The model answer is incomplete.";

export type SonarMonitorToolName = "get_sonar_quality_gate" | "search_sonar_issues";

export interface FrozenSonarToolResult {
  readonly tool: SonarMonitorToolName;
  readonly capturedAt: string;
  readonly content: Readonly<Record<string, unknown>>;
  readonly fingerprint: string;
}

export interface MonitorToolSnapshots {
  readonly qualityGate: Readonly<Record<string, unknown>>;
  readonly issues: Readonly<Record<string, unknown>>;
  readonly qualityGateFingerprint: string;
  readonly issuesFingerprint: string;
  readonly fingerprint: string;
}

export interface MonitorRecoveryPaths {
  readonly originalFailureEvidencePath: string;
  readonly recoveredEvidencePath: string;
  readonly recoveryFailedEvidencePath: string;
}

export interface MonitorRunIdentityValue {
  readonly runId: string;
  readonly traceId: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalJsonValue(value: unknown, seen: Set<object>): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Canonical JSON rejects non-finite numbers.");
    }
    return JSON.stringify(value);
  }
  if (value === undefined) {
    throw new Error("Canonical JSON rejects undefined values.");
  }
  if (typeof value !== "object") {
    throw new Error("Canonical JSON rejects unsupported values.");
  }
  if (seen.has(value)) {
    throw new Error("Canonical JSON rejects circular references.");
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJsonValue(item, seen)).join(",")}]`;
    }
    if (!isPlainObject(value)) {
      throw new Error("Canonical JSON rejects unexpected object types.");
    }
    const keys = Object.keys(value).sort(compareCodeUnits);
    const fields = keys.map((key) => {
      if (!Object.prototype.hasOwnProperty.call(value, key)) {
        throw new Error("Canonical JSON rejects unexpected object types.");
      }
      return `${JSON.stringify(key)}:${canonicalJsonValue(value[key], seen)}`;
    });
    return `{${fields.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value: unknown): string {
  return canonicalJsonValue(value, new Set());
}

export function fingerprintCanonicalJson(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

export function deepFreezeJson<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreezeJson(child);
    }
  }
  return value;
}

export function cloneAndFreezeJson<T>(value: T): T {
  const cloned = JSON.parse(canonicalJson(value)) as T;
  return deepFreezeJson(cloned);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (isPlainObject(value)) {
    return value;
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value) as unknown;
      return isPlainObject(parsed) ? parsed : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function requireIdentityPart(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Monitor run identity is missing ${label}.`);
  }
  return value.trim();
}

export class MonitorRunIdentity {
  private readonly pairs: MonitorRunIdentityValue[] = [];

  capture(runId: unknown, traceId: unknown): void {
    const next = {
      runId: requireIdentityPart(runId, "runId"),
      traceId: requireIdentityPart(traceId, "traceId"),
    };
    this.pairs.push(next);
  }

  resolve(): MonitorRunIdentityValue {
    if (this.pairs.length === 0) {
      throw new Error("Monitor run identity is missing runId and traceId.");
    }
    const first = this.pairs[0]!;
    for (const pair of this.pairs) {
      if (pair.runId !== first.runId || pair.traceId !== first.traceId) {
        throw new Error("Monitor run identity is inconsistent.");
      }
    }
    return first;
  }
}

export function wrapTraceSinkForIdentity(sink: TraceSink, identity: MonitorRunIdentity): TraceSink {
  return {
    async record(event: TraceEvent): Promise<void> {
      identity.capture(event.runId, event.traceId);
      await sink.record(event);
    },
  };
}

export async function assertFlushedTraceIdentity(
  list: (traceId?: string) => Promise<readonly TraceEvent[]>,
  identity: MonitorRunIdentityValue,
): Promise<void> {
  const events = await list();
  const started = events.find((event) => event.kind === "run.started");
  if (!started) {
    throw new Error("Flushed monitor trace is missing run.started.");
  }
  if (started.runId !== identity.runId || started.traceId !== identity.traceId) {
    throw new Error("Flushed monitor trace identity does not match the captured run identity.");
  }
}

export class MonitorSnapshotRecorder {
  readonly requestedPullRequest: string | null;
  private qualityGate: FrozenSonarToolResult | undefined;
  private issues: FrozenSonarToolResult | undefined;
  private captureFailed = false;
  private captureFailureReason: string | undefined;
  private inconsistent = false;

  constructor(requestedPullRequest: string | null) {
    this.requestedPullRequest = requestedPullRequest;
  }

  markCaptureFailed(reason: string): void {
    this.captureFailed = true;
    this.captureFailureReason = reason;
  }

  captureToolResult(tool: string, payload: unknown): void {
    if (tool !== "get_sonar_quality_gate" && tool !== "search_sonar_issues") {
      return;
    }
    const record = asRecord(payload);
    if (!record || record.apiStatus !== "success") {
      return;
    }
    try {
      const content = cloneAndFreezeJson(record);
      const fingerprint = fingerprintCanonicalJson(content);
      const frozen: FrozenSonarToolResult = Object.freeze({
        tool,
        capturedAt: new Date().toISOString(),
        content,
        fingerprint,
      });
      const current = tool === "get_sonar_quality_gate" ? this.qualityGate : this.issues;
      if (current && current.fingerprint !== fingerprint) {
        this.inconsistent = true;
        return;
      }
      if (tool === "get_sonar_quality_gate") {
        this.qualityGate = frozen;
      } else {
        this.issues = frozen;
      }
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.markCaptureFailed(reason);
    }
  }

  snapshotOrThrow(): MonitorToolSnapshots {
    if (this.captureFailed) {
      throw new Error(
        `Monitor snapshot capture failed: ${this.captureFailureReason ?? "capture error"}.`,
      );
    }
    if (this.inconsistent) {
      throw new Error("Monitor snapshot is inconsistent because successful tool results had different fingerprints.");
    }
    if (!this.qualityGate) {
      throw new Error("Monitor snapshot is missing a successful get_sonar_quality_gate result.");
    }
    if (!this.issues) {
      throw new Error("Monitor snapshot is missing a successful search_sonar_issues result.");
    }
    return validateMonitorToolSnapshots({
      requestedPullRequest: this.requestedPullRequest,
      qualityGate: this.qualityGate.content,
      issues: this.issues.content,
      qualityGateFingerprint: this.qualityGate.fingerprint,
      issuesFingerprint: this.issues.fingerprint,
    });
  }

  get failed(): boolean {
    return this.captureFailed;
  }

  get inconsistentSnapshot(): boolean {
    return this.inconsistent;
  }
}

function requireCompleteIssueSnapshot(issues: Readonly<Record<string, unknown>>): void {
  const rawIssues = issues.issues;
  if (!Array.isArray(rawIssues)) {
    throw new Error("Sonar issue snapshot is incomplete.");
  }
  const total = issues.total;
  const returnedCount = issues.returnedCount;
  if (typeof total !== "number" || typeof returnedCount !== "number") {
    throw new Error("Sonar issue snapshot is incomplete.");
  }
  if (total !== returnedCount || rawIssues.length !== total) {
    throw new Error("Sonar issue snapshot is incomplete.");
  }
}

export function validateMonitorToolSnapshots(input: {
  readonly requestedPullRequest: string | null;
  readonly qualityGate: Readonly<Record<string, unknown>>;
  readonly issues: Readonly<Record<string, unknown>>;
  readonly qualityGateFingerprint?: string;
  readonly issuesFingerprint?: string;
  readonly fingerprint?: string;
}): MonitorToolSnapshots {
  const qualityGate = cloneAndFreezeJson(input.qualityGate);
  const issues = cloneAndFreezeJson(input.issues);
  if (qualityGate.apiStatus !== "success" || issues.apiStatus !== "success") {
    throw new Error("Sonar snapshot is incomplete because a required tool did not succeed.");
  }
  if (qualityGate.projectKey !== NIGHTWATCH_PROJECT_KEY || issues.projectKey !== NIGHTWATCH_PROJECT_KEY) {
    throw new Error("Sonar snapshot project key does not match the NightWatch SRE project.");
  }
  requireCompleteIssueSnapshot(issues);
  assertConsistentSonarSnapshot({
    requestedPullRequest: input.requestedPullRequest,
    qualityGate: { ...qualityGate },
    issues: { ...issues },
  });
  const qualityGateFingerprint = fingerprintCanonicalJson(qualityGate);
  const issuesFingerprint = fingerprintCanonicalJson(issues);
  if (input.qualityGateFingerprint !== undefined && input.qualityGateFingerprint !== qualityGateFingerprint) {
    throw new Error("Quality-gate snapshot fingerprint does not match the captured payload.");
  }
  if (input.issuesFingerprint !== undefined && input.issuesFingerprint !== issuesFingerprint) {
    throw new Error("Issue snapshot fingerprint does not match the captured payload.");
  }
  const fingerprint = fingerprintCanonicalJson({
    projectKey: NIGHTWATCH_PROJECT_KEY,
    requestedPullRequest: input.requestedPullRequest,
    qualityGate,
    issues,
  });
  if (input.fingerprint !== undefined && input.fingerprint !== fingerprint) {
    throw new Error("Monitor snapshot fingerprint does not match the captured payloads.");
  }
  return Object.freeze({
    qualityGate,
    issues,
    qualityGateFingerprint,
    issuesFingerprint,
    fingerprint,
  });
}

export function wrapSonarToolForSnapshot(
  tool: ToolDefinition,
  recorder: MonitorSnapshotRecorder,
  identity: MonitorRunIdentity,
): ToolDefinition {
  return {
    ...tool,
    async execute(input, context: ToolExecutionContext) {
      if (typeof context.runId === "string" && context.runId.trim().length > 0 && typeof context.traceId === "string" && context.traceId.trim().length > 0) {
        identity.capture(context.runId, context.traceId);
      }
      const content = await tool.execute(input, context);
      recorder.captureToolResult(tool.name, content);
      return content;
    },
  };
}

export function allocateMonitorRecoveryPaths(stamp: string): MonitorRecoveryPaths {
  return {
    originalFailureEvidencePath: runsPath(`${stamp}-monitor-failed.jsonl`),
    recoveredEvidencePath: runsPath(`${stamp}-monitor-recovered.jsonl`),
    recoveryFailedEvidencePath: runsPath(`${stamp}-monitor-recovery-failed.jsonl`),
  };
}

export function isJsonValue(value: unknown): value is JsonValue {
  try {
    canonicalJson(value);
    return true;
  } catch {
    return false;
  }
}
