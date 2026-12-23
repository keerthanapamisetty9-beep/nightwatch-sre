import { randomUUID } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { JsonValue, RunOutput, ToolResult } from "@future-agi/omega-core";
import { containsSecret, redactSecrets } from "./credentials.js";
import { runsDir } from "./run-paths.js";

const REQUIRED_TOOLS = ["get_sonar_quality_gate", "search_sonar_issues"] as const;

export interface MonitorEvidence {
  readonly runId: string;
  readonly traceId: string;
  readonly toolResults: readonly ToolResult[];
  readonly content: string;
  readonly evidencePath: string;
}

function nowIso(): string {
  return new Date().toISOString();
}

function asText(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

function contentRecord(content: JsonValue): Record<string, unknown> | undefined {
  if (content !== null && typeof content === "object" && !Array.isArray(content)) {
    return content as Record<string, unknown>;
  }
  if (typeof content === "string") {
    try {
      const parsed = JSON.parse(content) as unknown;
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function toolSucceeded(result: ToolResult): boolean {
  if (!result.ok) {
    return false;
  }
  const record = contentRecord(result.content);
  return record?.apiStatus === "success";
}

export function assertSuccessfulMonitorTools(toolResults: readonly ToolResult[]): void {
  const failures: string[] = [];
  for (const name of REQUIRED_TOOLS) {
    const matches = toolResults.filter((result) => result.name === name);
    if (matches.length === 0) {
      failures.push(`${name} was not executed`);
      continue;
    }
    if (!matches.some(toolSucceeded)) {
      const last = matches[matches.length - 1];
      const detail = last?.error ?? asText(last?.content ?? "no successful result");
      failures.push(`${name} did not succeed (${detail})`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`Live Sonar monitoring failed: ${failures.join("; ")}`);
  }
}

function evidenceLine(event: Record<string, unknown>): string {
  return redactSecrets(JSON.stringify({ ts: nowIso(), ...event }));
}

export async function writeMonitorEvidence(output: RunOutput): Promise<string> {
  await mkdir(runsDir(), { recursive: true });
  const stamp = nowIso().replace(/[:.]/g, "-");
  const evidencePath = join(runsDir(), `${stamp}-monitor.jsonl`);
  const latestPath = join(runsDir(), "latest-monitor.jsonl");

  const lines = [
    evidenceLine({
      event: "run.started",
      runId: output.id,
      traceId: output.traceId,
      sessionId: output.sessionId,
      agentId: output.agentId,
    }),
    ...output.toolResults.map((result) =>
      evidenceLine({
        event: "tool.result",
        runId: output.id,
        traceId: output.traceId,
        tool: result.name,
        ok: result.ok,
        error: result.error ?? null,
        content: result.content,
      }),
    ),
    evidenceLine({
      event: "run.completed",
      runId: output.id,
      traceId: output.traceId,
      toolCount: output.toolResults.length,
      content: asText(output.content),
    }),
  ];

  const body = `${lines.join("\n")}\n`;
  if (containsSecret(body)) {
    throw new Error("Refusing to write evidence: a credential value was detected in the log payload.");
  }

  await writeFile(evidencePath, body, "utf8");
  await writeFile(latestPath, body, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  return evidencePath;
}

async function writeLatestMonitorLine(evidencePath: string, line: string): Promise<void> {
  if (containsSecret(line)) {
    throw new Error("Refusing to write failure evidence: a credential value was detected in the log payload.");
  }
  const latestPath = join(runsDir(), "latest-monitor.jsonl");
  await writeFile(evidencePath, `${line}\n`, "utf8");
  await writeFile(latestPath, `${line}\n`, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
}

export async function writeMonitorFailure(
  reason: string,
  extra?: Record<string, unknown>,
  evidencePath?: string,
): Promise<string> {
  await mkdir(runsDir(), { recursive: true });
  const stamp = nowIso().replace(/[:.]/g, "-");
  const path = evidencePath ?? join(runsDir(), `${stamp}-monitor-failed.jsonl`);
  const line = evidenceLine({
    event: "run.failed",
    reason,
    ...extra,
  });
  await writeLatestMonitorLine(path, line);
  return path;
}

export interface MonitorRecoveredEvidenceInput {
  readonly evidencePath: string;
  readonly runId: string;
  readonly traceId: string;
  readonly qualityGate: unknown;
  readonly issues: unknown;
  readonly originalFailure: string;
  readonly originalFailureCode: "MODEL_STREAM_INTERRUPTED";
  readonly originalFailureEvidencePath: string;
  readonly recoveredEvidencePath: string;
  readonly snapshotFingerprint: string;
  readonly notice: string;
}

export async function writeMonitorRecoveredEvidence(input: MonitorRecoveredEvidenceInput): Promise<string> {
  if (input.evidencePath !== input.recoveredEvidencePath) {
    throw new Error("Recovered monitor evidence path does not match the predeclared destination.");
  }
  await mkdir(runsDir(), { recursive: true });
  const lines = [
    evidenceLine({
      event: "run.recovered",
      runId: input.runId,
      traceId: input.traceId,
      qualityGate: input.qualityGate,
      issues: input.issues,
      originalFailure: input.originalFailure,
      originalFailureCode: input.originalFailureCode,
      originalFailureEvidencePath: input.originalFailureEvidencePath,
      recoveredEvidencePath: input.recoveredEvidencePath,
      snapshotFingerprint: input.snapshotFingerprint,
      recoveryUsed: true,
      modelAnswerComplete: false,
      notice: input.notice,
    }),
  ];
  const body = `${lines.join("\n")}\n`;
  if (containsSecret(body)) {
    throw new Error("Refusing to write recovered monitor evidence: a credential value was detected in the log payload.");
  }
  const latestPath = join(runsDir(), "latest-monitor.jsonl");
  await writeFile(input.evidencePath, body, "utf8");
  await writeFile(latestPath, body, "utf8");
  await assertEvidenceHasNoSecrets(input.evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  return input.evidencePath;
}

export async function writeMonitorRecoveryFailure(
  evidencePath: string,
  reason: string,
  extra: Record<string, unknown>,
): Promise<string> {
  await mkdir(runsDir(), { recursive: true });
  const line = evidenceLine({
    event: "run.recovery_failed",
    reason,
    ...extra,
  });
  await writeLatestMonitorLine(evidencePath, line);
  return evidencePath;
}

export async function assertEvidenceHasNoSecrets(path: string): Promise<void> {
  const text = await readFile(path, "utf8");
  if (containsSecret(text)) {
    throw new Error(`Evidence file ${path} contains a credential value.`);
  }
}

export interface PlanEvidenceInput {
  readonly startedAt: string;
  readonly endedAt: string;
  readonly runId: string;
  readonly traceId: string;
  readonly task: string;
  readonly resultFile: string;
  readonly tracePath: string;
  readonly supervisorSessionId: string;
  readonly tirionSessionId: string;
  readonly outcome: { readonly status: string; readonly reason?: string };
  readonly exitCode: number;
  readonly exitClassification: string;
  readonly finalText: string;
  readonly checkout: { readonly head: string; readonly unchanged: boolean };
}

export async function writePlanEvidence(input: PlanEvidenceInput): Promise<string> {
  if (input.exitClassification !== "success" || input.outcome.status !== "completed") {
    throw new Error("Refusing to write plan success evidence for an incomplete or failed Tirion run.");
  }
  await mkdir(runsDir(), { recursive: true });
  const evidencePath = join(runsDir(), `${input.startedAt.replace(/[:.]/g, "-")}-tirion-plan.jsonl`);
  const latestPath = join(runsDir(), "latest-tirion-plan.jsonl");
  const lines = [
    evidenceLine({
      event: "plan.started",
      startedAt: input.startedAt,
      runId: input.runId,
      traceId: input.traceId,
      task: input.task,
      applyAuthorized: false,
    }),
    evidenceLine({
      event: "plan.completed",
      startedAt: input.startedAt,
      endedAt: input.endedAt,
      runId: input.runId,
      traceId: input.traceId,
      supervisorSessionId: input.supervisorSessionId,
      tirionSessionId: input.tirionSessionId,
      outcome: input.outcome,
      exitCode: input.exitCode,
      exitClassification: input.exitClassification,
      resultFile: input.resultFile,
      tracePath: input.tracePath,
      checkout: input.checkout,
      finalText: input.finalText,
    }),
  ];
  const body = `${lines.join("\n")}\n`;
  if (containsSecret(body)) {
    throw new Error("Refusing to write plan evidence: a credential value was detected in the log payload.");
  }
  await writeFile(evidencePath, body, "utf8");
  await writeFile(latestPath, body, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  return evidencePath;
}

export interface ApprovalEvidenceInput {
  readonly event: "approval.created" | "approval.verified" | "approval.consumed" | "approval.rejected";
  readonly approvalId?: string;
  readonly actor?: string;
  readonly createdBy?: string;
  readonly task?: string;
  readonly worktreeId?: string;
  readonly scope?: readonly string[];
  readonly expiresAt?: string;
  readonly consumed?: boolean;
  readonly code?: string;
  readonly reason?: string;
  readonly evidenceDir?: string;
}

export async function writeApprovalEvidence(input: ApprovalEvidenceInput): Promise<string> {
  const evidenceDir = input.evidenceDir ?? runsDir();
  await mkdir(evidenceDir, { recursive: true });
  const evidencePath = join(
    evidenceDir,
    `${nowIso().replace(/[:.]/g, "-")}-${randomUUID()}-tirion-approval.jsonl`,
  );
  const latestPath = join(evidenceDir, "latest-tirion-approval.jsonl");
  const line = evidenceLine({
    event: input.event,
    approvalId: input.approvalId ?? null,
    actor: input.actor ?? null,
    createdBy: input.createdBy ?? null,
    task: input.task ?? null,
    worktreeId: input.worktreeId ?? null,
    scope: input.scope ?? null,
    expiresAt: input.expiresAt ?? null,
    consumed: input.consumed ?? false,
    code: input.code ?? null,
    reason: input.reason ?? null,
    applyAuthorized: false,
  });
  if (containsSecret(line)) {
    throw new Error("Refusing to write approval evidence: a credential value was detected in the log payload.");
  }
  await writeFile(evidencePath, `${line}\n`, "utf8");
  await writeFile(latestPath, `${line}\n`, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  return evidencePath;
}

export interface InvestigationEvidenceInput {
  readonly startedAt: string;
  readonly endedAt: string;
  readonly status: "completed" | "no_findings";
  readonly monitorRunId: string;
  readonly monitorTraceId: string;
  readonly monitorEvidencePath: string;
  readonly monitorTracePath: string;
  readonly qualityGate: unknown;
  readonly issueTotal: number;
  readonly returnedCount: number;
  readonly selectedFinding: unknown;
  readonly tirion?: {
    readonly runId: string;
    readonly traceId: string;
    readonly resultFile: string;
    readonly evidencePath: string;
    readonly sessionId: string;
  };
  readonly investigation?: unknown;
  readonly reportPath: string;
  readonly checkoutUnchanged: boolean;
  readonly requestedContext?: {
    readonly scope: "main" | "pullRequest";
    readonly pullRequest: string | null;
  };
  readonly serverConfirmedPullRequest?: string | null;
  readonly analyzedRevision?: string | null;
  readonly worktreeHead?: string | null;
  readonly recoveryUsed?: boolean;
  readonly originalFailure?: string | null;
  readonly originalFailureCode?: string | null;
  readonly originalFailureEvidencePath?: string | null;
  readonly recoveredEvidencePath?: string | null;
  readonly snapshotFingerprint?: string | null;
  readonly modelAnswerComplete?: boolean;
  readonly recoveryNotice?: string | null;
}

export async function writeInvestigationEvidence(input: InvestigationEvidenceInput): Promise<string> {
  if (input.status !== "completed" && input.status !== "no_findings") {
    throw new Error("Refusing to write investigation success evidence for an unsuccessful investigation.");
  }
  if (input.status === "completed" && (input.tirion === undefined || input.investigation === undefined)) {
    throw new Error("Refusing to write investigation success evidence without a Tirion investigation result.");
  }
  if (input.status === "no_findings") {
    if (input.issueTotal !== 0 || input.returnedCount !== 0) {
      throw new Error("Refusing to write no_findings evidence when the live snapshot still reports unresolved issues.");
    }
    if (input.selectedFinding !== null || input.tirion !== undefined || input.investigation !== undefined) {
      throw new Error("Refusing to write no_findings evidence with a selected finding or Tirion result.");
    }
  }
  if (input.status === "completed" && (input.issueTotal < 1 || input.selectedFinding === null)) {
    throw new Error("Refusing to write completed investigation evidence without a live selected finding.");
  }
  if (!input.checkoutUnchanged) {
    throw new Error("Refusing to write investigation success evidence after a checkout change.");
  }
  await mkdir(runsDir(), { recursive: true });
  const evidencePath = join(runsDir(), `${input.startedAt.replace(/[:.]/g, "-")}-investigation.jsonl`);
  const latestPath = join(runsDir(), "latest-investigation.jsonl");
  const lines = [
    evidenceLine({
      event: "investigation.started",
      startedAt: input.startedAt,
      monitorRunId: input.monitorRunId,
      monitorTraceId: input.monitorTraceId,
      requestedContext: input.requestedContext ?? { scope: "main", pullRequest: null },
      serverConfirmedPullRequest: input.serverConfirmedPullRequest ?? null,
      analyzedRevision: input.analyzedRevision ?? null,
      worktreeHead: input.worktreeHead ?? null,
      recoveryUsed: input.recoveryUsed ?? false,
      originalFailure: input.originalFailure ?? null,
      originalFailureCode: input.originalFailureCode ?? null,
      originalFailureEvidencePath: input.originalFailureEvidencePath ?? null,
      recoveredEvidencePath: input.recoveredEvidencePath ?? null,
      snapshotFingerprint: input.snapshotFingerprint ?? null,
      modelAnswerComplete: input.modelAnswerComplete ?? true,
      applyAuthorized: false,
    }),
    evidenceLine({
      event: "investigation.completed",
      startedAt: input.startedAt,
      endedAt: input.endedAt,
      status: input.status,
      monitorRunId: input.monitorRunId,
      monitorTraceId: input.monitorTraceId,
      monitorEvidencePath: input.monitorEvidencePath,
      monitorTracePath: input.monitorTracePath,
      requestedContext: input.requestedContext ?? { scope: "main", pullRequest: null },
      serverConfirmedPullRequest: input.serverConfirmedPullRequest ?? null,
      analyzedRevision: input.analyzedRevision ?? null,
      worktreeHead: input.worktreeHead ?? null,
      qualityGate: input.qualityGate,
      issueTotal: input.issueTotal,
      returnedCount: input.returnedCount,
      selectedFinding: input.selectedFinding,
      tirion: input.tirion ?? null,
      investigation: input.investigation ?? null,
      reportPath: input.reportPath,
      checkoutUnchanged: input.checkoutUnchanged,
      recoveryUsed: input.recoveryUsed ?? false,
      originalFailure: input.originalFailure ?? null,
      originalFailureCode: input.originalFailureCode ?? null,
      originalFailureEvidencePath: input.originalFailureEvidencePath ?? null,
      recoveredEvidencePath: input.recoveredEvidencePath ?? null,
      snapshotFingerprint: input.snapshotFingerprint ?? null,
      modelAnswerComplete: input.modelAnswerComplete ?? true,
      recoveryNotice: input.recoveryNotice ?? null,
      applyAuthorized: false,
    }),
  ];
  const body = `${lines.join("\n")}\n`;
  if (containsSecret(body)) {
    throw new Error("Refusing to write investigation evidence: a credential value was detected in the log payload.");
  }
  await writeFile(evidencePath, body, "utf8");
  await writeFile(latestPath, body, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  return evidencePath;
}

export async function writeInvestigationFailure(
  reason: string,
  extra?: Record<string, unknown>,
  evidencePath?: string,
): Promise<string> {
  await mkdir(runsDir(), { recursive: true });
  const targetEvidencePath =
    evidencePath ?? join(runsDir(), `${nowIso().replace(/[:.]/g, "-")}-investigation-failed.jsonl`);
  const line = evidenceLine({
    event: "investigation.failed",
    reason,
    applyAuthorized: false,
    ...extra,
  });
  if (containsSecret(line)) {
    throw new Error("Refusing to write investigation failure evidence: a credential value was detected in the log payload.");
  }
  const latestPath = join(runsDir(), "latest-investigation.jsonl");
  const latestReportPath = join(runsDir(), "latest-investigation-report.md");
  const report = [
    "# NightWatch SRE investigation report",
    "",
    "- Status: failed",
    `- Apply authorized: false`,
    `- Reason: ${redactSecrets(reason)}`,
    "",
  ].join("\n");
  if (containsSecret(report)) {
    throw new Error("Refusing to write investigation failure report: a credential value was detected.");
  }
  await writeFile(targetEvidencePath, `${line}\n`, "utf8");
  await writeFile(latestPath, `${line}\n`, "utf8");
  await writeFile(latestReportPath, report, "utf8");
  await assertEvidenceHasNoSecrets(targetEvidencePath);
  await assertEvidenceHasNoSecrets(latestPath);
  await assertEvidenceHasNoSecrets(latestReportPath);
  return targetEvidencePath;
}

export async function writePlanFailure(
  reason: string,
  extra?: Record<string, unknown>,
): Promise<string> {
  await mkdir(runsDir(), { recursive: true });
  const evidencePath = join(runsDir(), `${nowIso().replace(/[:.]/g, "-")}-tirion-plan-failed.jsonl`);
  const line = evidenceLine({
    event: "plan.failed",
    reason,
    applyAuthorized: false,
    ...extra,
  });
  if (containsSecret(line)) {
    throw new Error("Refusing to write plan failure evidence: a credential value was detected in the log payload.");
  }
  await writeFile(evidencePath, `${line}\n`, "utf8");
  await assertEvidenceHasNoSecrets(evidencePath);
  return evidencePath;
}
