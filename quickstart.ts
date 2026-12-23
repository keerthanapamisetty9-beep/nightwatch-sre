import {
  createProviderFromModel,
  FileTraceSink,
  isModelStreamInterruptedError,
  OmegaRuntime,
  ProviderRegistry,
  SkillRegistry,
  ToolRegistry,
  type AgentSpec,
  type JsonValue,
  type RunOutput,
  type ToolDefinition,
  type ToolResult,
  type TraceEvent,
} from "@future-agi/omega-core";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import agentJson from "./omega.agent.json" with { type: "json" };
import { snapshotCheckout } from "./checkout.js";
import { loadLocalEnv, redactSecrets, requireMonitorCredentials } from "./credentials.js";
import { runsDir, runsPath } from "./run-paths.js";
import {
  assertSuccessfulMonitorTools,
  writeMonitorEvidence,
  writeMonitorFailure,
  writeMonitorRecoveredEvidence,
  writeMonitorRecoveryFailure,
} from "./evidence.js";
import {
  allocateMonitorRecoveryPaths,
  assertFlushedTraceIdentity,
  MODEL_STREAM_INTERRUPTED_CODE,
  MONITOR_RECOVERY_NOTICE,
  MonitorRunIdentity,
  MonitorSnapshotRecorder,
  wrapSonarToolForSnapshot,
  wrapTraceSinkForIdentity,
  type MonitorRecoveryPaths,
  type MonitorToolSnapshots,
} from "./monitor-snapshot.js";
import { scaffoldSkills } from "./skills.js";
import {
  assertConsistentSonarSnapshot,
  bindSonarQueryContext,
  createSonarTools,
  parseOptionalPullRequestFlag,
  pullRequestRevisionDiagnostics,
  resolveVerifiedPullRequestRevision,
  type VerifiedPullRequestRevision,
} from "./sonar-tools.js";
import { scaffoldTools } from "./tools.js";

loadLocalEnv();

export const MONITOR_INPUT =
  "Perform a live SonarQube monitoring check. You must call get_sonar_quality_gate and search_sonar_issues before answering. search_sonar_issues returns every unresolved issue in one snapshot. Report only findings supported by the tool results. Include the quality gate status, issue total, and returned issue count.";

export function monitorInputFor(pullRequest?: string): string {
  if (pullRequest === undefined) {
    return MONITOR_INPUT;
  }
  return (
    `${MONITOR_INPUT} The operator bound this check to one pull-request snapshot. ` +
    "The Sonar tools already query that bound pull request. Report only that snapshot and do not mix in main-branch findings."
  );
}

export function monitorFailureEvidencePath(error: unknown): string | undefined {
  if (error !== null && typeof error === "object" && "monitorFailureEvidencePath" in error) {
    const value = (error as { monitorFailureEvidencePath?: unknown }).monitorFailureEvidencePath;
    return typeof value === "string" && value.length > 0 ? value : undefined;
  }
  return undefined;
}

export function monitorRecoveryFailureEvidencePath(error: unknown): string | undefined {
  if (error !== null && typeof error === "object" && "monitorRecoveryFailureEvidencePath" in error) {
    const value = (error as { monitorRecoveryFailureEvidencePath?: unknown }).monitorRecoveryFailureEvidencePath;
    return typeof value === "string" && value.length > 0 ? value : undefined;
  }
  return undefined;
}

function attachMonitorFailurePaths(
  error: Error,
  originalFailureEvidencePath: string,
  recoveryFailureEvidencePath?: string,
): Error & {
  monitorFailureEvidencePath: string;
  monitorRecoveryFailureEvidencePath?: string;
} {
  const wrapped = error as Error & {
    monitorFailureEvidencePath: string;
    monitorRecoveryFailureEvidencePath?: string;
  };
  wrapped.monitorFailureEvidencePath = originalFailureEvidencePath;
  if (recoveryFailureEvidencePath) {
    wrapped.monitorRecoveryFailureEvidencePath = recoveryFailureEvidencePath;
  }
  return wrapped;
}

async function recordMonitorFailure(reason: string, extra?: Record<string, unknown>): Promise<Error> {
  const evidencePath = await writeMonitorFailure(reason, extra);
  return attachMonitorFailurePaths(new Error(reason), evidencePath);
}

export interface CompletedMonitorResult {
  readonly kind: "completed";
  readonly output: RunOutput;
  readonly runId: string;
  readonly traceId: string;
  readonly evidencePath: string;
  readonly tracePath: string;
  readonly qualityGate: Record<string, unknown>;
  readonly issues: Record<string, unknown>;
}

export interface RecoveredMonitorResult {
  readonly kind: "recovered";
  readonly runId: string;
  readonly traceId: string;
  readonly evidencePath: string;
  readonly tracePath: string;
  readonly toolSnapshots: MonitorToolSnapshots;
  readonly qualityGate: Readonly<Record<string, unknown>>;
  readonly issues: Readonly<Record<string, unknown>>;
  readonly recovery: {
    readonly used: true;
    readonly originalFailure: string;
    readonly originalFailureCode: "MODEL_STREAM_INTERRUPTED";
    readonly originalFailureEvidencePath: string;
    readonly recoveredEvidencePath: string;
    readonly snapshotFingerprint: string;
    readonly modelAnswerComplete: false;
  };
  readonly notice: typeof MONITOR_RECOVERY_NOTICE;
}

export type LiveMonitorResult = CompletedMonitorResult | RecoveredMonitorResult;

export interface LiveMonitorRuntimeContext {
  readonly runtime: OmegaRuntime;
  readonly agent: AgentSpec;
  readonly sonarTools: readonly ToolDefinition[];
  readonly trace: {
    record(event: TraceEvent): Promise<void> | void;
    list(traceId?: string): Promise<TraceEvent[]>;
  };
}

export interface LiveMonitorOptions {
  readonly pullRequest?: string;
  readonly runRuntime?: (context: LiveMonitorRuntimeContext) => Promise<RunOutput>;
  readonly readCheckoutHead?: () => Promise<string>;
  readonly resolveRevision?: (pullRequest: string) => Promise<VerifiedPullRequestRevision>;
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

function successfulToolContent(
  toolResults: readonly ToolResult[],
  name: string,
): Record<string, unknown> {
  const match = [...toolResults]
    .reverse()
    .find((result) => result.name === name && result.ok && contentRecord(result.content)?.apiStatus === "success");
  const record = match ? contentRecord(match.content) : undefined;
  if (!record) {
    throw new Error(`Live Sonar monitoring did not return a successful ${name} snapshot.`);
  }
  return record;
}

async function failRecovery(
  originalFailure: string,
  laterReason: string,
  paths: MonitorRecoveryPaths,
  diagnostics: Record<string, string> = {},
): Promise<never> {
  await writeMonitorRecoveryFailure(paths.recoveryFailedEvidencePath, laterReason, {
    originalFailure,
    originalFailureCode: MODEL_STREAM_INTERRUPTED_CODE,
    originalFailureEvidencePath: paths.originalFailureEvidencePath,
    recoveryFailedEvidencePath: paths.recoveryFailedEvidencePath,
    recoveryUsed: false,
    modelAnswerComplete: false,
    ...diagnostics,
  });
  const error = attachMonitorFailurePaths(
    new Error(laterReason),
    paths.originalFailureEvidencePath,
    paths.recoveryFailedEvidencePath,
  );
  Object.assign(error, diagnostics);
  throw error;
}

async function recoverInterruptedMonitor(input: {
  readonly error: unknown;
  readonly recorder: MonitorSnapshotRecorder;
  readonly identity: MonitorRunIdentity;
  readonly trace: FileTraceSink;
  readonly paths: MonitorRecoveryPaths;
  readonly tracePath: string;
  readonly requestedPullRequest: string | null;
  readonly startedHead: string;
  readonly readCheckoutHead: () => Promise<string>;
  readonly resolveRevision: (pullRequest: string) => Promise<VerifiedPullRequestRevision>;
}): Promise<RecoveredMonitorResult> {
  const originalFailure = input.error instanceof Error ? input.error.message : String(input.error);
  await writeMonitorFailure(
    originalFailure,
    {
      originalFailureCode: MODEL_STREAM_INTERRUPTED_CODE,
      originalFailureEvidencePath: input.paths.originalFailureEvidencePath,
    },
    input.paths.originalFailureEvidencePath,
  );

  try {
    const identity = input.identity.resolve();
    await assertFlushedTraceIdentity((traceId) => input.trace.list(traceId), identity);
    const snapshots = input.recorder.snapshotOrThrow();
    if (input.requestedPullRequest === null) {
      const currentHead = await input.readCheckoutHead();
      if (currentHead !== input.startedHead) {
        throw new Error("Main checkout HEAD changed before monitor recovery.");
      }
    } else {
      const revision = await input.resolveRevision(input.requestedPullRequest);
      if (revision.pullRequest !== input.requestedPullRequest) {
        throw new Error("Verified pull-request revision does not match the operator-bound pull request.");
      }
      if (revision.sonarRevision !== revision.githubHeadSha) {
        throw new Error("Sonar analysis revision does not match the GitHub pull-request head SHA.");
      }
    }
    await writeMonitorRecoveredEvidence({
      evidencePath: input.paths.recoveredEvidencePath,
      runId: identity.runId,
      traceId: identity.traceId,
      qualityGate: snapshots.qualityGate,
      issues: snapshots.issues,
      originalFailure,
      originalFailureCode: MODEL_STREAM_INTERRUPTED_CODE,
      originalFailureEvidencePath: input.paths.originalFailureEvidencePath,
      recoveredEvidencePath: input.paths.recoveredEvidencePath,
      snapshotFingerprint: snapshots.fingerprint,
      notice: MONITOR_RECOVERY_NOTICE,
    });
    return {
      kind: "recovered",
      runId: identity.runId,
      traceId: identity.traceId,
      evidencePath: input.paths.recoveredEvidencePath,
      tracePath: input.tracePath,
      toolSnapshots: snapshots,
      qualityGate: snapshots.qualityGate,
      issues: snapshots.issues,
      recovery: {
        used: true,
        originalFailure,
        originalFailureCode: MODEL_STREAM_INTERRUPTED_CODE,
        originalFailureEvidencePath: input.paths.originalFailureEvidencePath,
        recoveredEvidencePath: input.paths.recoveredEvidencePath,
        snapshotFingerprint: snapshots.fingerprint,
        modelAnswerComplete: false,
      },
      notice: MONITOR_RECOVERY_NOTICE,
    };
  } catch (error) {
    if (monitorRecoveryFailureEvidencePath(error)) {
      throw error;
    }
    const laterReason = error instanceof Error ? error.message : String(error);
    return failRecovery(originalFailure, laterReason, input.paths, pullRequestRevisionDiagnostics(error));
  }
}

export function runDefaultLiveMonitorRuntime(
  context: Pick<LiveMonitorRuntimeContext, "runtime" | "agent">,
  pullRequest?: string,
): Promise<RunOutput> {
  return context.runtime.run(
    context.agent,
    {
      input: monitorInputFor(pullRequest),
      sessionId: "nightwatch-monitor",
      userId: "local-user",
      workspaceId: "local-workspace",
    },
    { initialToolChoice: "required" },
  );
}

export async function runLiveMonitor(options?: LiveMonitorOptions): Promise<LiveMonitorResult> {
  const identity = new MonitorRunIdentity();
  let recoveryPaths: MonitorRecoveryPaths | undefined;
  let interrupted = false;
  let completedRunId: string | undefined;
  let completedTraceId: string | undefined;
  try {
    requireMonitorCredentials();

    const binding = bindSonarQueryContext(options?.pullRequest);
    const snapshotRecorder = new MonitorSnapshotRecorder(binding.pullRequest);
    const agent = agentJson as AgentSpec;
    if (agent.model === "echo") {
      throw new Error("Refusing to run monitoring with the echo model. Configure a hosted model.");
    }

    await mkdir(runsDir(), { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const tracePath = runsPath(`${stamp}-trace.json`);
    recoveryPaths = allocateMonitorRecoveryPaths(stamp);
    const fileTrace = new FileTraceSink(tracePath);
    const trace = wrapTraceSinkForIdentity(fileTrace, identity);
    const readCheckoutHead = options?.readCheckoutHead ?? (async () => (await snapshotCheckout(resolve("."))).head);
    const startedHead = await readCheckoutHead();

    const providers = new ProviderRegistry().register(createProviderFromModel(agent.model));
    const tools = new ToolRegistry();
    const boundSonarTools =
      binding.pullRequest === null ? createSonarTools() : createSonarTools({ pullRequest: binding.pullRequest });
    const wrappedSonarTools = boundSonarTools.map((tool) => wrapSonarToolForSnapshot(tool, snapshotRecorder, identity));
    for (const tool of [...scaffoldTools, ...wrappedSonarTools]) {
      tools.register(tool);
    }
    const skills = new SkillRegistry();
    for (const skill of scaffoldSkills) {
      skills.register(skill);
    }

    const runtime = new OmegaRuntime({
      providers,
      tools,
      skills,
      trace,
      maxTurns: 8,
    });

    const runRuntime =
      options?.runRuntime ??
      ((context: LiveMonitorRuntimeContext) =>
        runDefaultLiveMonitorRuntime(context, binding.pullRequest ?? undefined));

    let output: RunOutput;
    try {
      output = await runRuntime({
        runtime,
        agent,
        sonarTools: wrappedSonarTools,
        trace: {
          record: (event) => trace.record(event),
          list: (traceId) => fileTrace.list(traceId),
        },
      });
    } catch (error) {
      if (!isModelStreamInterruptedError(error)) {
        throw error;
      }
      interrupted = true;
      return await recoverInterruptedMonitor({
        error,
        recorder: snapshotRecorder,
        identity,
        trace: fileTrace,
        paths: recoveryPaths,
        tracePath,
        requestedPullRequest: binding.pullRequest,
        startedHead,
        readCheckoutHead,
        resolveRevision: options?.resolveRevision ?? resolveVerifiedPullRequestRevision,
      });
    }

    completedRunId = output.id;
    completedTraceId = output.traceId;
    assertSuccessfulMonitorTools(output.toolResults);
    const qualityGate = successfulToolContent(output.toolResults, "get_sonar_quality_gate");
    const issues = successfulToolContent(output.toolResults, "search_sonar_issues");
    assertConsistentSonarSnapshot({
      requestedPullRequest: binding.pullRequest,
      qualityGate,
      issues,
    });
    const evidencePath = await writeMonitorEvidence(output);
    return {
      kind: "completed",
      output,
      runId: output.id,
      traceId: output.traceId,
      evidencePath,
      tracePath,
      qualityGate,
      issues,
    };
  } catch (error) {
    if (monitorFailureEvidencePath(error) || monitorRecoveryFailureEvidencePath(error)) {
      throw error;
    }
    const reason = error instanceof Error ? error.message : String(error);
    if (interrupted && recoveryPaths) {
      throw attachMonitorFailurePaths(new Error(reason), recoveryPaths.originalFailureEvidencePath);
    }
    const extra: Record<string, unknown> = {};
    if (completedRunId) {
      extra.runId = completedRunId;
    }
    if (completedTraceId) {
      extra.traceId = completedTraceId;
    }
    throw await recordMonitorFailure(reason, Object.keys(extra).length > 0 ? extra : undefined);
  }
}

async function main(): Promise<void> {
  try {
    requireMonitorCredentials();
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    const evidencePath = await writeMonitorFailure(reason);
    console.error(reason);
    console.error(`Failure evidence: ${evidencePath}`);
    process.exitCode = 1;
    return;
  }

  const agent = agentJson as AgentSpec;
  if (agent.model === "echo") {
    const reason = "Refusing to run monitoring with the echo model. Configure a hosted model.";
    const evidencePath = await writeMonitorFailure(reason);
    console.error(reason);
    console.error(`Failure evidence: ${evidencePath}`);
    process.exitCode = 1;
    return;
  }

  try {
    const pullRequest = parseOptionalPullRequestFlag(process.argv.slice(2));
    const monitor = await runLiveMonitor(pullRequest === undefined ? undefined : { pullRequest });
    if (monitor.kind === "completed") {
      const summary = {
        runId: monitor.runId,
        traceId: monitor.traceId,
        evidencePath: monitor.evidencePath,
        tracePath: monitor.tracePath,
        tools: monitor.output.toolResults.map((result) => ({
          name: result.name,
          ok: result.ok,
          error: result.error ?? null,
        })),
      };
      console.log(
        redactSecrets(
          typeof monitor.output.content === "string"
            ? monitor.output.content
            : JSON.stringify(monitor.output.content),
        ),
      );
      console.log(redactSecrets(JSON.stringify(summary, null, 2)));
      return;
    }

    console.log(redactSecrets(monitor.notice));
    console.log(
      redactSecrets(
        JSON.stringify(
          {
            kind: monitor.kind,
            runId: monitor.runId,
            traceId: monitor.traceId,
            evidencePath: monitor.evidencePath,
            tracePath: monitor.tracePath,
            recoveryUsed: true,
            modelAnswerComplete: false,
            originalFailure: monitor.recovery.originalFailure,
            originalFailureEvidencePath: monitor.recovery.originalFailureEvidencePath,
            snapshotFingerprint: monitor.recovery.snapshotFingerprint,
            tools: ["get_sonar_quality_gate", "search_sonar_issues"],
          },
          null,
          2,
        ),
      ),
    );
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    const evidencePath =
      monitorRecoveryFailureEvidencePath(error) ??
      monitorFailureEvidencePath(error) ??
      (await writeMonitorFailure(reason));
    console.error(redactSecrets(reason));
    console.error(`Failure evidence: ${evidencePath}`);
    const originalPath = monitorFailureEvidencePath(error);
    const recoveryPath = monitorRecoveryFailureEvidencePath(error);
    if (originalPath && recoveryPath && originalPath !== recoveryPath) {
      console.error(`Original failure evidence: ${originalPath}`);
    }
    process.exitCode = 1;
  }
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  return typeof entry === "string" && pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isDirectRun()) {
  await main();
}
