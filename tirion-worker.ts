import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { chmod, lstat, mkdir, mkdtemp, open, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { FileTraceSink } from "@future-agi/omega-core";
import type { LocalSandbox } from "@future-agi/omega-core";
import {
  CommandSubagentRunner,
  FileSubagentSessionStore,
  SubagentSupervisor,
  createShellSubagentProfile,
  type SubagentSessionRecord,
} from "@future-agi/omega-core/subagents";
import {
  containsSecret,
  loadLocalEnv,
  redactSecrets,
} from "./credentials.js";
import {
  assertEvidenceHasNoSecrets,
  writePlanEvidence,
  writePlanFailure,
} from "./evidence.js";
import { assertCheckoutUnchanged, parseGitSha, snapshotCheckout } from "./checkout.js";
import { runsDir, runsPath } from "./run-paths.js";
import { assertTirionConfinement, assertTirionOutputDirectory, createTirionSandbox } from "./tirion-sandbox.js";

const PLAN_TIMEOUT_MS = 660_000;
const TIRION_TIMEOUT_SECONDS = 600;
const REPO_ROOT = resolve(".");
const OUTPUT_DIRECTORY_PREFIX = "nightwatch-tirion-result-";
const RESULT_FILE_NAME = "tirion-plan-result.json";
const MAX_RESULT_BYTES = 4 * 1024 * 1024;

export interface PlanOnlyTirionOptions {
  readonly root?: string;
  readonly expectedHead?: string;
}

export interface PlanOnlyTirionDeps {
  /** Absolute path to a Tirion executable; it is allowlisted by that exact path only. */
  readonly tirionCommand?: string;
}

export interface TirionOutputDirectory {
  readonly path: string;
  readonly resultFile: string;
  readonly dev: number;
  readonly ino: number;
}

export function tirionOutputDirectoryPrefix(): string {
  return OUTPUT_DIRECTORY_PREFIX;
}

export async function createTirionOutputDirectory(investigationRoot: string): Promise<TirionOutputDirectory> {
  const base = await realpath(tmpdir());
  const path = await mkdtemp(join(base, OUTPUT_DIRECTORY_PREFIX));
  await chmod(path, 0o700);
  const stats = await lstat(path);
  const directory = {
    path,
    resultFile: join(path, RESULT_FILE_NAME),
    dev: stats.dev,
    ino: stats.ino,
  };
  try {
    assertTirionOutputDirectory(path, investigationRoot);
    assertTirionOutputDirectory(path, REPO_ROOT);
  } catch (error) {
    await removeTirionOutputDirectory(directory);
    throw error;
  }
  return directory;
}

async function assertOutputDirectoryIdentity(directory: TirionOutputDirectory): Promise<void> {
  const stats = await lstat(directory.path);
  if (!stats.isDirectory() || stats.isSymbolicLink() || stats.dev !== directory.dev || stats.ino !== directory.ino) {
    throw new Error(`Tirion output directory was replaced: ${directory.path}`);
  }
}

export async function removeTirionOutputDirectory(directory: TirionOutputDirectory): Promise<void> {
  try {
    await assertOutputDirectoryIdentity(directory);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw new Error(`Refusing to remove unexpected Tirion output path: ${directory.path}`);
  }
  // rm does not follow symlinks inside the tree; the identity check above rejects a swapped top-level path.
  await rm(directory.path, { recursive: true, force: false });
}

const DEFAULT_PLAN_TASK =
  "Create a concise plan for NightWatch SRE reliability work in this repository. Inspect the current code and propose next steps. Do not edit, create, or delete files. Do not run Git write operations. Do not push, create pull requests, or contact GitHub. Do not claim Vortex analysis or Vortex checks have run.";

export interface TirionResultJson {
  readonly session_id: string;
  readonly final_text: string;
  readonly outcome: {
    readonly status: string;
    readonly reason?: string;
  };
  readonly exit_code: number;
  readonly exit_classification: string;
}

function nowIso(): string {
  return new Date().toISOString();
}

function stamp(): string {
  return nowIso().replace(/[:.]/g, "-");
}

function refuseApplyAttempt(argv: readonly string[]): void {
  const blocked = argv.filter((arg) =>
    ["--apply", "apply", "--mode", "build", "--approve"].includes(arg),
  );
  if (blocked.length > 0) {
    throw new Error(
      "Stage 1 is plan-only. Apply mode and approval bypasses are not implemented.",
    );
  }
}

export function resolveTirionCommand(): string {
  return process.env.TIRION_BIN?.trim() || "tirion";
}

function childEnvWithoutSonar(): Record<string, string> {
  // inheritEnv is false, so host secrets such as SONAR_TOKEN are not copied.
  // Do not add SONAR_TOKEN here.
  return {};
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

const SAFE_TOKEN = /^[A-Za-z0-9_.-]{1,64}$/;

function safeToken(value: unknown): string | null {
  return typeof value === "string" && SAFE_TOKEN.test(value) ? value : null;
}

function safeCount(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** Facts about a Tirion run that did not succeed. Only short tokens and counts: never output bodies. */
export interface TirionRunFacts {
  readonly tirionSessionId: string | null;
  readonly outcomeStatus: string | null;
  readonly exitCode: number;
  readonly exitClassification: string | null;
  readonly incompleteReason: string | null;
  readonly permissionMode: string | null;
  readonly permissionsDenied: number | null;
  readonly toolCalls: number | null;
  readonly toolSuccesses: number | null;
  readonly toolErrors: number | null;
}

/** Tirion reported a result that is not a success (failed, incomplete, or permission-denied). */
export class TirionRunNotSuccessfulError extends Error {
  constructor(readonly facts: TirionRunFacts, source: string) {
    const details = [
      `outcome.status ${facts.outcomeStatus ?? "unrecognized"}`,
      `exit_code ${facts.exitCode}`,
      `exit_classification ${facts.exitClassification ?? "unrecognized"}`,
      ...(facts.incompleteReason ? [`incomplete reason ${facts.incompleteReason}`] : []),
      ...(facts.permissionsDenied !== null
        ? [`${facts.permissionsDenied} permission request(s) denied${facts.permissionMode ? ` under ${facts.permissionMode}` : ""}`]
        : []),
    ];
    const permission = facts.exitClassification === "permission_fail" || facts.incompleteReason === "fail_on_ask"
      ? " Tirion asked for a permission that plan-only runs never grant."
      : "";
    super(`Tirion ${source} reports an unsuccessful run: ${details.join(", ")}.${permission}`);
    this.name = "TirionRunNotSuccessfulError";
  }
}

export function runFacts(record: Record<string, unknown>, exitCode: number): TirionRunFacts {
  const outcome = asRecord(record.outcome);
  const incomplete = asRecord(record.incomplete);
  const permissions = asRecord(record.permissions);
  const tools = asRecord(record.tools);
  return {
    tirionSessionId: safeToken(record.session_id),
    outcomeStatus: safeToken(outcome?.status),
    exitCode,
    exitClassification: safeToken(record.exit_classification),
    incompleteReason: safeToken(incomplete?.reason) ?? safeToken(outcome?.reason),
    permissionMode: safeToken(permissions?.mode),
    permissionsDenied: safeCount(permissions?.denied),
    toolCalls: safeCount(tools?.calls),
    toolSuccesses: safeCount(tools?.successes),
    toolErrors: safeCount(tools?.errors),
  };
}

export function parseResultJson(raw: string, source: string): TirionResultJson {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error(`Tirion ${source} is not valid JSON.`);
  }
  const record = asRecord(parsed);
  if (!record) {
    throw new Error(`Tirion ${source} is not a JSON object.`);
  }
  const outcome = asRecord(record.outcome);
  if (typeof record.session_id !== "string" || record.session_id.trim().length === 0) {
    throw new Error(`Tirion ${source} is missing session_id.`);
  }
  if (!outcome || typeof outcome.status !== "string") {
    throw new Error(`Tirion ${source} is missing outcome.status.`);
  }
  if (typeof record.exit_code !== "number") {
    throw new Error(`Tirion ${source} is missing exit_code.`);
  }
  if (typeof record.exit_classification !== "string") {
    throw new Error(`Tirion ${source} is missing exit_classification.`);
  }
  if (outcome.status !== "completed" || record.exit_code !== 0 || record.exit_classification !== "success") {
    throw new TirionRunNotSuccessfulError(runFacts(record, record.exit_code), source);
  }
  if (typeof record.final_text !== "string") {
    throw new Error(`Tirion ${source} is missing final_text.`);
  }
  return {
    session_id: record.session_id,
    final_text: record.final_text,
    outcome: {
      status: outcome.status,
      ...(typeof outcome.reason === "string" ? { reason: outcome.reason } : {}),
    },
    exit_code: record.exit_code,
    exit_classification: record.exit_classification,
  };
}

/** Supervisor facts for failure evidence. Output is recorded by size only, never by content. */
export function executionFacts(session: SubagentSessionRecord): Record<string, unknown> {
  const result = session.result;
  return {
    supervisorSessionId: session.id,
    supervisorStatus: session.status,
    processExitCode: result?.exitCode ?? null,
    timedOut: result?.timedOut ?? null,
    cancelled: result?.cancelled ?? null,
    durationMs: result?.durationMs ?? null,
    stdoutBytes: result ? Buffer.byteLength(result.stdout, "utf8") : null,
    stderrBytes: result ? Buffer.byteLength(result.stderr, "utf8") : null,
  };
}

function assertPlanSucceeded(
  session: SubagentSessionRecord,
  result: TirionResultJson,
): void {
  const failures: string[] = [];
  if (session.status !== "succeeded") {
    failures.push(`supervisor status is ${session.status}`);
  }
  if (session.result?.timedOut) {
    failures.push("run timed out");
  }
  if (session.result?.cancelled) {
    failures.push("run was cancelled");
  }
  if (session.result?.exitCode !== 0) {
    failures.push(`Tirion exit code is ${session.result?.exitCode ?? "missing"}`);
  }
  if (result.exit_code !== 0) {
    failures.push(`result-json exit_code is ${result.exit_code}`);
  }
  if (result.exit_classification !== "success") {
    failures.push(`exit_classification is ${result.exit_classification}`);
  }
  if (result.outcome.status !== "completed") {
    failures.push(`outcome.status is ${result.outcome.status}`);
  }
  if (failures.length > 0) {
    throw new Error(
      `Plan-only Tirion run is not successful: ${failures.join("; ")}. Interrupted, incomplete, or failed runs are never reported as successful.`,
    );
  }
}

export async function readResultFile(directory: TirionOutputDirectory): Promise<string> {
  await assertOutputDirectoryIdentity(directory);
  const path = directory.resultFile;
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ELOOP") {
      throw new Error(`Tirion result file is a symbolic link: ${path}`);
    }
    throw new Error(`Tirion result file was not written: ${path}`);
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new Error(`Tirion result file is not a regular file: ${path}`);
    }
    if (stats.nlink !== 1) {
      throw new Error(`Tirion result file has unexpected hard links: ${path}`);
    }
    if (stats.size > MAX_RESULT_BYTES) {
      throw new Error(`Tirion result file is too large: ${path}`);
    }
    return await handle.readFile("utf8");
  } finally {
    await handle.close();
  }
}

export function assertStdoutMatchesResultFile(fromFile: TirionResultJson, fromStdout: TirionResultJson): void {
  if (fromFile.session_id !== fromStdout.session_id) {
    throw new Error("Tirion stdout and result file session_id values do not match.");
  }
  const mismatched: string[] = [];
  if (fromFile.outcome.status !== fromStdout.outcome.status) {
    mismatched.push("outcome.status");
  }
  if (fromFile.exit_code !== fromStdout.exit_code) {
    mismatched.push("exit_code");
  }
  if (fromFile.exit_classification !== fromStdout.exit_classification) {
    mismatched.push("exit_classification");
  }
  if (fromFile.final_text !== fromStdout.final_text) {
    mismatched.push("final_text");
  }
  if (mismatched.length > 0) {
    throw new Error(`Tirion stdout and result file disagree on ${mismatched.join(", ")}.`);
  }
}

async function runSupervisedTirion(options: {
  readonly supervisor: SubagentSupervisor;
  readonly sandbox: LocalSandbox;
  readonly trace: FileTraceSink;
  readonly runId: string;
  readonly traceId: string;
  readonly task: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly cwd: string;
  readonly command: string;
}): Promise<SubagentSessionRecord> {
  const profile = createShellSubagentProfile({
    id: "tirion-plan",
    name: "Tirion plan worker",
    runtime: "code-agent",
    command: options.command,
    args: options.args,
    cwd: options.cwd,
    env: childEnvWithoutSonar(),
    timeoutMs: options.timeoutMs,
    description: "Plan-only Tirion headless run",
  });

  const started = await options.supervisor.start({
    task: options.task,
    profile,
    sandbox: options.sandbox,
    trace: options.trace,
    stdin: "",
    timeoutMs: options.timeoutMs,
    cwd: options.cwd,
    env: childEnvWithoutSonar(),
    parent: {
      runId: options.runId,
      traceId: options.traceId,
      sessionId: "nightwatch-tirion-plan",
    },
    metadata: {
      mode: "plan",
      applyAuthorized: false,
    },
  });

  return options.supervisor.wait(started.id);
}

export interface PlanOnlyResult {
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
  readonly evidencePath: string;
}

export async function runPlanOnlyTirion(
  task: string,
  options?: PlanOnlyTirionOptions,
  deps?: PlanOnlyTirionDeps,
): Promise<PlanOnlyResult> {
  loadLocalEnv();

  const investigationRoot = resolve(options?.root ?? REPO_ROOT);
  const expectedHead = options?.expectedHead === undefined ? undefined : parseGitSha(options.expectedHead);
  const tirionCommand = deps?.tirionCommand ?? resolveTirionCommand();
  const commandAllowlist = deps?.tirionCommand === undefined ? ["tirion"] : [deps.tirionCommand];
  const startedAt = nowIso();
  const runStamp = stamp();
  const runId = `run_${randomUUID()}`;
  const traceId = `trace_${randomUUID()}`;
  const resultFile = runsPath(`${runStamp}-tirion-plan-result.json`);
  const tracePath = runsPath(`${runStamp}-tirion-plan-trace.json`);
  const sessionStorePath = runsPath("tirion-plan-sessions.json");

  await mkdir(runsDir(), { recursive: true });
  const before = await snapshotCheckout(investigationRoot);
  if (expectedHead !== undefined && parseGitSha(before.head) !== expectedHead) {
    await writePlanFailure(
      `Tirion checkout HEAD ${before.head} does not match the verified PR revision ${expectedHead}.`,
      { startedAt, endedAt: nowIso(), runId, traceId, analyzedRevision: before.head, expectedHead, checkoutUnchanged: true },
    );
    throw new Error(`Tirion checkout HEAD ${before.head} does not match the verified PR revision ${expectedHead}.`);
  }

  let sandbox: LocalSandbox | undefined;
  let outputDirectory: TirionOutputDirectory | undefined;
  let planSession: SubagentSessionRecord | undefined;
  const trace = new FileTraceSink(tracePath);
  const runner = new CommandSubagentRunner({
    defaultTimeoutMs: PLAN_TIMEOUT_MS,
    previewChars: 4000,
  });
  const supervisor = new SubagentSupervisor({
    runner,
    store: new FileSubagentSessionStore(sessionStorePath),
  });

  try {
    outputDirectory = await createTirionOutputDirectory(investigationRoot);
    sandbox = await createTirionSandbox({
      root: investigationRoot,
      timeoutMs: PLAN_TIMEOUT_MS,
      commandAllowlist,
      outputDirectory: outputDirectory.path,
    });
    const confinement = assertTirionConfinement(sandbox);
    if (confinement.shell.mechanism !== "macos-seatbelt") {
      throw new Error("Tirion will not run unsandboxed.");
    }
    const doctor = await runSupervisedTirion({
      supervisor,
      sandbox,
      trace,
      runId,
      traceId,
      task: "Check that a Tirion provider is configured. Print the doctor report only.",
      args: ["doctor", "--only", "providers", "--json", "--no-update-check"],
      timeoutMs: 60_000,
      cwd: investigationRoot,
      command: tirionCommand,
    });
    if (doctor.status !== "succeeded" || doctor.result?.exitCode !== 0) {
      throw new Error(
        "Tirion provider preflight failed. Configure a Tirion provider before a plan-only run.",
      );
    }
    const doctorJson = asRecord(JSON.parse(doctor.result.stdout) as unknown);
    const doctorData = asRecord(doctorJson?.data);
    if (doctorData?.ok !== true) {
      throw new Error("Tirion doctor reported that providers are not ready.");
    }

    const session = await runSupervisedTirion({
      supervisor,
      sandbox,
      trace,
      runId,
      traceId,
      task,
      args: [
        "--cd",
        investigationRoot,
        "--mode",
        "plan",
        "--access",
        "workspace",
        "--prompt-permission-mode",
        "fail-on-ask",
        "--shell-sandbox",
        "required",
        "--no-subagents",
        "--quiet",
        "--format",
        "result-json",
        "--result-file",
        outputDirectory.resultFile,
        "--timeout",
        String(TIRION_TIMEOUT_SECONDS),
        "--prompt",
        task,
      ],
      timeoutMs: PLAN_TIMEOUT_MS,
      cwd: investigationRoot,
      command: tirionCommand,
    });
    planSession = session;

    const stdout = session.result?.stdout ?? "";
    const stderr = session.result?.stderr ?? "";
    if (containsSecret(stdout) || containsSecret(stderr)) {
      throw new Error("Refusing to continue: a credential value was detected in Tirion output.");
    }

    const fileRaw = await readResultFile(outputDirectory);
    if (containsSecret(fileRaw)) {
      throw new Error("Refusing to continue: a credential value was detected in the Tirion result file.");
    }

    const fromFile = parseResultJson(fileRaw, "result file");
    const fromStdout = parseResultJson(stdout, "stdout");
    assertStdoutMatchesResultFile(fromFile, fromStdout);
    assertPlanSucceeded(session, fromFile);
    assertPlanSucceeded(session, fromStdout);

    const after = await snapshotCheckout(investigationRoot);
    assertCheckoutUnchanged(before, after, "Investigation checkout changed during the plan-only run");
    if (expectedHead !== undefined && parseGitSha(after.head) !== expectedHead) {
      throw new Error(`Tirion checkout HEAD ${after.head} does not match the verified PR revision ${expectedHead}.`);
    }

    await writeFile(resultFile, fileRaw, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await assertEvidenceHasNoSecrets(resultFile);

    const endedAt = nowIso();
    const evidencePath = await writePlanEvidence({
      startedAt,
      endedAt,
      runId,
      traceId,
      task,
      resultFile: resolve(resultFile),
      tracePath: resolve(tracePath),
      supervisorSessionId: session.id,
      tirionSessionId: fromFile.session_id,
      outcome: fromFile.outcome,
      exitCode: fromFile.exit_code,
      exitClassification: fromFile.exit_classification,
      finalText: fromFile.final_text,
      checkout: {
        head: after.head,
        unchanged: true,
      },
    });
    await assertEvidenceHasNoSecrets(evidencePath);

    return {
      startedAt,
      endedAt,
      runId,
      traceId,
      task,
      resultFile: resolve(resultFile),
      tracePath: resolve(tracePath),
      supervisorSessionId: session.id,
      tirionSessionId: fromFile.session_id,
      outcome: fromFile.outcome,
      exitCode: fromFile.exit_code,
      exitClassification: fromFile.exit_classification,
      finalText: fromFile.final_text,
      checkout: {
        head: after.head,
        unchanged: true,
      },
      evidencePath,
    };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    let checkoutUnchanged = false;
    try {
      const after = await snapshotCheckout(investigationRoot);
      assertCheckoutUnchanged(before, after, "Investigation checkout changed during the plan-only run");
      checkoutUnchanged = true;
    } catch {
      checkoutUnchanged = false;
    }
    await writePlanFailure(reason, {
      startedAt,
      endedAt: nowIso(),
      runId,
      traceId,
      analyzedRevision: before.head,
      expectedHead: expectedHead ?? null,
      checkoutUnchanged,
      ...(planSession ? { execution: executionFacts(planSession) } : {}),
      ...(error instanceof TirionRunNotSuccessfulError ? { tirion: error.facts } : {}),
    });
    throw error instanceof Error ? error : new Error(reason);
  } finally {
    supervisor.dispose();
    await sandbox?.dispose();
    if (outputDirectory) {
      await removeTirionOutputDirectory(outputDirectory);
    }
  }
}

async function main(): Promise<void> {
  loadLocalEnv();
  refuseApplyAttempt(process.argv.slice(2));
  const task = process.argv.slice(2).join(" ").trim() || DEFAULT_PLAN_TASK;

  try {
    const result = await runPlanOnlyTirion(task);
    const summary = {
      status: "completed",
      runId: result.runId,
      traceId: result.traceId,
      tirionSessionId: result.tirionSessionId,
      supervisorSessionId: result.supervisorSessionId,
      outcome: result.outcome,
      exitCode: result.exitCode,
      exitClassification: result.exitClassification,
      startedAt: result.startedAt,
      endedAt: result.endedAt,
      evidencePath: result.evidencePath,
      resultFile: result.resultFile,
      tracePath: result.tracePath,
      checkoutUnchanged: true,
      applyAuthorized: false,
    };
    console.log(redactSecrets(result.finalText));
    console.log(redactSecrets(JSON.stringify(summary, null, 2)));
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    console.error(redactSecrets(reason));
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
