import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { compareCodeUnits } from "./compare.js";
import {
  ApprovalRejectedError,
  consumeApproval,
  verifyApproval,
  type ApprovalRecord,
  type ApprovalRejectionCode,
} from "./approvals.js";
import { assertCheckoutUnchanged, snapshotCheckout, type CheckoutSnapshot } from "./checkout.js";
import { containsSecret, redactSecrets } from "./credentials.js";
import { assertEvidenceHasNoSecrets } from "./evidence.js";
import {
  PatchBindingError,
  assertApprovalPostdatesCoding,
  loadPatchBinding,
  patchApprovalLookup,
  readRunFile,
  type LoadedPatchBinding,
  type PatchBinding,
} from "./patch-approvals.js";
import { runsPath } from "./run-paths.js";
import { localRepositoryName } from "./sonar-coding.js";
import { checkCandidateSonar, type SonarGetJson, type SonarRecheckResult } from "./sonar-recheck.js";
import { GITHUB_FULL_NAME } from "./sonar-tools.js";
import {
  createIsolatedClone,
  diffClone,
  inspectClone,
  isolatedGit,
  removeIsolatedClone,
  type IsolatedClone,
} from "./tirion-coding-worker.js";
import { DependencyError, prepareDependencies, type DependencyReport } from "./validation-dependencies.js";
import {
  EnvironmentFailedError,
  EnvironmentUnavailableError,
  REQUIRED_VALIDATION_SUITES,
  environmentRefusals,
  localSeatbeltEnvironment,
  missingCapabilities,
  suiteOutputSha256,
  type EnvironmentPreflight,
  type ValidationAttestation,
  type ValidationCapability,
  type ValidationEnvironment,
  type ValidationEnvironmentFactory,
  type ValidationEnvironmentInfo,
} from "./validation-environment.js";

const execFileAsync = promisify(execFile);

const REPO_ROOT = resolve(".");
const MAX_PATCH_BYTES = 512 * 1024;
const DEFAULT_COMMAND_TIMEOUT_MS = 10 * 60_000;
const MAX_SUMMARY_CHARS = 1_500;
const SCRIPT_NAME = /^[a-z][a-z0-9:_-]{0,63}$/;
const REGULAR_FILE_MODES = new Set(["100644", "100755"]);
const CANDIDATE_IDENTITY = { name: "NightWatch Candidate", email: "nightwatch-candidate@localhost" };

/** The npm scripts every candidate must pass; see {@link REQUIRED_VALIDATION_SUITES}. */
export const REQUIRED_VALIDATION_SCRIPTS: readonly string[] = REQUIRED_VALIDATION_SUITES.map((suite) => suite.script);

export type PatchValidationStatus =
  | "approval_required"
  | "approval_rejected"
  | "binding_rejected"
  | "patch_rejected"
  | "apply_failed"
  | "validation_failed"
  | "validation_blocked"
  | "validation_incomplete"
  | "validation_simulated"
  | "locally_validated"
  | "validated"
  | "error";

export type CommandStatus = "passed" | "failed" | "timed_out" | "blocked" | "not_run";

export interface TestCounts {
  readonly tests: number;
  readonly pass: number;
  readonly fail: number;
  readonly cancelled: number;
  readonly skipped: number;
  readonly todo: number;
}

export interface ValidationCommandRecord {
  readonly script: string;
  readonly command: string;
  /** Required suites come from the fixed manifest; operators can only add to them. */
  readonly required: boolean;
  readonly requires: readonly ValidationCapability[];
  readonly status: CommandStatus;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly durationMs: number;
  readonly stdoutBytes: number;
  readonly stderrBytes: number;
  readonly outputSha256: string | null;
  /** The tail of the combined output, with secrets redacted. */
  readonly summary: string;
  readonly reason: string | null;
  readonly tests: TestCounts | null;
  /** Capabilities the environment refused while the suite ran (from its output). */
  readonly refusals: readonly ValidationCapability[];
  /** True when the suite only "passed" because a test double claimed a capability or the whole environment. */
  readonly simulated: boolean;
}

export type ValidationOverallStatus = "passed" | "failed" | "blocked" | "incomplete" | "simulated" | "not_run";

export interface SonarNotChecked {
  readonly status: "not_checked";
  readonly reason: string;
}

export interface PatchValidationRequest {
  /** Operator-bound: the checkout the clone is made from. Its origin must be the NightWatch repository. */
  readonly repoRoot: string;
  /** Operator-bound: the Stage 2 `sonar-coding-workflow` evidence that names the patch. */
  readonly workflowEvidencePath: string;
  /** Operator-bound: the human approval for this exact patch binding; absent means approval is still required. */
  readonly approvalId?: string;
  /** Operator-bound npm scripts run after {@link REQUIRED_VALIDATION_SCRIPTS}; they become required too. */
  readonly additionalScripts?: readonly string[];
  /**
   * Operator-bound installed `node_modules` copied (copy-on-write) into the clone and verified against the
   * candidate's lockfile. Required whenever the candidate's lockfile lists packages; nothing is ever installed.
   */
  readonly dependencySource?: string;
  readonly commandTimeoutMs?: number;
  /** Where suites run; defaults to {@link localSeatbeltEnvironment}. Test doubles are recorded as simulated. */
  readonly environment?: ValidationEnvironmentFactory;
  /** Read-only Sonar access for the candidate re-check; absent means Sonar is not checked. */
  readonly sonar?: { readonly get: SonarGetJson };
  readonly approvalStore?: { readonly storeDir?: string; readonly keyPath?: string };
  readonly now?: () => Date;
}

export interface PatchValidationResult {
  readonly status: PatchValidationStatus;
  readonly reason: string;
  readonly approval: {
    readonly required: boolean;
    readonly approvalId: string | null;
    readonly verified: boolean;
    readonly consumed: boolean;
    readonly rejection: ApprovalRejectionCode | null;
    readonly actor: string | null;
    readonly createdAt: string | null;
    readonly taskHash: string | null;
  };
  readonly binding: PatchBinding | null;
  readonly patch: { readonly path: string | null; readonly sha256: string | null; readonly bytes: number | null };
  readonly candidate: {
    readonly branch: string;
    readonly revision: string;
    readonly tree: string;
    readonly baseRevision: string;
    readonly diffSha256: string;
    readonly additions: number;
    readonly deletions: number;
  } | null;
  readonly appliedFiles: readonly string[];
  readonly rejectedChanges: readonly string[];
  readonly validation: {
    readonly status: ValidationOverallStatus;
    readonly commands: readonly ValidationCommandRecord[];
    readonly dependencies: DependencyReport | null;
    readonly environment: ValidationEnvironmentInfo | { readonly unavailable: string; readonly details?: Readonly<Record<string, unknown>> } | null;
    /** The environment's checks before the approval was consumed (isolated runners only). */
    readonly preflight: EnvironmentPreflight | null;
    /** The environment's own sealed evidence and whether it verified (isolated runners only). */
    readonly attestation: ValidationAttestation | null;
  };
  readonly sonar: SonarRecheckResult | SonarNotChecked;
  readonly original: { readonly repoRoot: string; readonly unchanged: boolean | null };
  readonly cleanup: { readonly cloneRemoved: boolean; readonly outputRemoved: boolean; readonly problems: readonly string[] };
  readonly evidencePath: string | null;
  readonly pushed: false;
  readonly prOpened: false;
  readonly merged: false;
  readonly deployed: false;
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reasonOf(error: unknown): string {
  return redactSecrets(error instanceof Error ? error.message : String(error));
}

class StageError extends Error {
  constructor(
    readonly status: PatchValidationStatus,
    message: string,
    readonly rejectedChanges: readonly string[] = [],
  ) {
    super(message);
  }
}

/**
 * Structural check of the patch text before Git sees it: one section per file, every file in the allowed list, and
 * nothing but in-place content edits of regular files (no creates, deletes, renames, copies, mode or type changes,
 * symlinks, or binary hunks).
 */
export function inspectPatchText(patch: string, allowedFiles: readonly string[]): { files: string[]; problems: string[] } {
  const allowed = new Set(allowedFiles);
  const problems: string[] = [];
  const files: string[] = [];
  const sections = patch.split(/^(?=diff --git )/m);
  if (sections[0] !== undefined && !sections[0].startsWith("diff --git ")) {
    if (sections[0].trim().length > 0) problems.push("patch has content before its first file section");
    sections.shift();
  }
  if (sections.length === 0) problems.push("patch changes no files");
  for (const section of sections) {
    const lines = section.split("\n");
    const header = /^diff --git a\/(\S+) b\/(\S+)$/.exec(lines[0] ?? "");
    if (!header || header[1] !== header[2]) {
      problems.push(`unsupported file header: ${JSON.stringify((lines[0] ?? "").slice(0, 120))}`);
      continue;
    }
    const path = header[1]!;
    if (files.includes(path)) problems.push(`${path} appears more than once`);
    files.push(path);
    if (!allowed.has(path)) problems.push(`${path} is outside the approved files`);
    const hunkStart = lines.findIndex((line) => line.startsWith("@@"));
    const meta = lines.slice(1, hunkStart === -1 ? lines.length : hunkStart);
    const index = meta.filter((line) => line.startsWith("index "));
    const indexMode = index.length === 1 ? /^index [0-9a-f]{40}\.\.[0-9a-f]{40} (\d{6})$/.exec(index[0]!) : null;
    if (!indexMode || !REGULAR_FILE_MODES.has(indexMode[1]!)) {
      problems.push(`${path} is not an in-place edit of a regular file`);
    }
    if (!meta.includes(`--- a/${path}`) || !meta.includes(`+++ b/${path}`)) {
      problems.push(`${path} does not edit the same path it names`);
    }
    for (const line of meta) {
      if (!/^(index |--- a\/|\+\+\+ b\/)/.test(line)) {
        problems.push(`${path} has unsupported metadata: ${JSON.stringify(line.slice(0, 80))}`);
      }
    }
    if (hunkStart === -1) problems.push(`${path} has no content hunks`);
  }
  return { files: files.sort(compareCodeUnits), problems };
}

function gitEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: process.env.HOME ?? "/",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    LC_ALL: "C",
    TZ: "UTC",
    ...extra,
  };
}

async function cloneGit(clone: IsolatedClone, args: readonly string[], extraEnv: NodeJS.ProcessEnv = {}): Promise<string> {
  const { stdout } = await execFileAsync(
    "git",
    ["-C", clone.path, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "commit.gpgSign=false", ...args],
    { env: gitEnv(extraEnv), encoding: "utf8", maxBuffer: 16 * 1024 * 1024 },
  );
  return stdout;
}

const FORBIDDEN_CLONE_PATH = /(^|\/)(\.env(\.(?!example$)[^/]*)?|\.npmrc|\.netrc|\.git-credentials|id_rsa|id_ed25519|[^/]*\.pem|[^/]*\.key)$|^(data|runs)\//;

async function assertCloneHasNoLocalState(clone: IsolatedClone): Promise<void> {
  const tracked = (await isolatedGit(clone.path, ["ls-files", "-z"])).split("\0").filter(Boolean);
  const leaked = tracked.filter((path) => FORBIDDEN_CLONE_PATH.test(path));
  if (leaked.length > 0) {
    throw new StageError("binding_rejected", `the revision tracks local state or credentials (${leaked.slice(0, 5).join(", ")}); refusing to validate it.`);
  }
}

function candidateBranch(binding: PatchBinding): string {
  const slug = binding.issueKey.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 60) || "issue";
  return `nightwatch/candidate/${slug}-${binding.patchSha256.slice(0, 12)}`;
}

async function applyApprovedPatch(
  clone: IsolatedClone,
  loaded: LoadedPatchBinding,
  patch: Buffer,
): Promise<{ appliedFiles: string[]; candidate: NonNullable<PatchValidationResult["candidate"]> }> {
  const { binding } = loaded;
  const patchFile = join(clone.parentPath, "approved.patch");
  await writeFile(patchFile, patch, { flag: "wx", mode: 0o600 });

  const summary = (await cloneGit(clone, ["apply", "--summary", patchFile])).trim();
  if (summary.length > 0) {
    throw new StageError("patch_rejected", "the patch creates, deletes, renames, or changes the mode of a file.", summary.split("\n").slice(0, 10));
  }
  const numstat = (await cloneGit(clone, ["apply", "--numstat", "-z", patchFile])).split("\0").filter(Boolean);
  const touched = numstat.map((entry) => entry.split("\t")[2] ?? "").sort(compareCodeUnits);
  const outside = touched.filter((path) => !binding.allowedFiles.includes(path));
  if (outside.length > 0 || numstat.some((entry) => entry.startsWith("-\t-\t"))) {
    throw new StageError("patch_rejected", "Git reads the patch as touching files outside the approval or binary content.", outside);
  }
  try {
    await cloneGit(clone, ["apply", "--check", patchFile]);
    await cloneGit(clone, ["apply", patchFile]);
  } catch (error) {
    throw new StageError("apply_failed", `git apply refused the approved patch at ${binding.revision}: ${reasonOf(error)}`);
  }

  const inspection = await inspectClone(clone, binding.revision, binding.allowedFiles);
  const unexpected = inspection.changes.filter((change) => !change.allowed).map((change) => `${change.path} (${change.change})`);
  if (unexpected.length > 0 || inspection.metadataProblems.length > 0) {
    throw new StageError("patch_rejected", "applying the patch changed something outside the approved files.", [...unexpected, ...inspection.metadataProblems]);
  }
  const appliedFiles = inspection.changes.map((change) => change.path).sort(compareCodeUnits);
  const diff = await diffClone(clone, binding.revision, binding.allowedFiles);
  if (diff.summary.patchSha256 !== binding.patchSha256) {
    throw new StageError("patch_rejected", "the applied change does not reproduce the approved patch hash.");
  }

  const branch = candidateBranch(binding);
  await cloneGit(clone, ["check-ref-format", "--branch", branch]);
  await cloneGit(clone, ["add", "--", ...appliedFiles.map((file) => `:(literal)${file}`)]);
  const tree = (await cloneGit(clone, ["write-tree"])).trim();
  const message = [
    `NightWatch candidate fix for SonarQube ${binding.issueKey} (${binding.rule})`,
    "",
    `Base-Revision: ${binding.revision}`,
    `Patch-SHA256: ${binding.patchSha256}`,
    `Coding-Run: ${binding.codingRunId}`,
    "",
  ].join("\n");
  const date = new Date(Date.parse(loaded.codingEndedAt)).toISOString();
  const identity = {
    GIT_AUTHOR_NAME: CANDIDATE_IDENTITY.name,
    GIT_AUTHOR_EMAIL: CANDIDATE_IDENTITY.email,
    GIT_AUTHOR_DATE: date,
    GIT_COMMITTER_NAME: CANDIDATE_IDENTITY.name,
    GIT_COMMITTER_EMAIL: CANDIDATE_IDENTITY.email,
    GIT_COMMITTER_DATE: date,
  };
  const commitFile = join(clone.parentPath, "commit-message.txt");
  await writeFile(commitFile, message, { flag: "wx", mode: 0o600 });
  const revision = (await cloneGit(clone, ["commit-tree", tree, "-p", binding.revision, "-F", commitFile], identity)).trim();
  await cloneGit(clone, ["update-ref", `refs/heads/${branch}`, revision, ""]);
  await cloneGit(clone, ["symbolic-ref", "HEAD", `refs/heads/${branch}`]);

  const parents = (await cloneGit(clone, ["rev-list", "--parents", "-n", "1", revision])).trim().split(" ");
  const committed = await cloneGit(clone, [
    "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--binary", "--full-index", binding.revision, revision,
    "--", ...binding.allowedFiles.map((file) => `:(literal)${file}`),
  ]);
  const status = (await cloneGit(clone, ["status", "--porcelain=v1", "-uall"])).trim();
  if (parents.length !== 2 || parents[1] !== binding.revision || sha256(committed) !== binding.patchSha256 || status.length > 0) {
    throw new StageError("apply_failed", "the candidate commit does not reproduce the approved patch on the verified revision.");
  }
  return {
    appliedFiles,
    candidate: {
      branch,
      revision,
      tree,
      baseRevision: binding.revision,
      diffSha256: sha256(committed),
      additions: diff.summary.additions,
      deletions: diff.summary.deletions,
    },
  };
}

function summarize(stdout: string, stderr: string): string {
  const combined = `${stdout}${stdout && stderr ? "\n" : ""}${stderr}`.trim();
  const tail = combined.length > MAX_SUMMARY_CHARS ? `…${combined.slice(-MAX_SUMMARY_CHARS)}` : combined;
  return redactSecrets(tail);
}

interface PlannedSuite {
  readonly script: string;
  readonly required: boolean;
  readonly requires: readonly ValidationCapability[];
}

function commandRecord(suite: PlannedSuite, status: CommandStatus, reason: string): ValidationCommandRecord {
  return {
    script: suite.script,
    command: `npm run --silent ${suite.script}`,
    required: suite.required,
    requires: suite.requires,
    status,
    exitCode: null,
    timedOut: false,
    durationMs: 0,
    stdoutBytes: 0,
    stderrBytes: 0,
    outputSha256: null,
    summary: "",
    reason,
    tests: null,
    refusals: [],
    simulated: false,
  };
}

/** The node:test summary (`# tests N`, `# pass N`, …) the runner prints last; null when there is none. */
export function parseTestCounts(output: string): TestCounts | null {
  const last = (name: string): number | null => {
    const matches = [...output.matchAll(new RegExp(`^# ${name} (\\d+)\\s*$`, "gm"))];
    const value = matches.at(-1)?.[1];
    return value === undefined ? null : Number(value);
  };
  const tests = last("tests");
  if (tests === null) return null;
  return {
    tests,
    pass: last("pass") ?? 0,
    fail: last("fail") ?? 0,
    cancelled: last("cancelled") ?? 0,
    skipped: last("skipped") ?? 0,
    todo: last("todo") ?? 0,
  };
}

/**
 * One suite's outcome from what it printed and how it exited. An environment refusal means the suite never really
 * ran (`blocked`) even when it exited 0, and a test suite passes only if every test it reports actually passed.
 */
export function classifySuiteRun(
  script: string,
  run: { readonly exitCode: number | null; readonly timedOut: boolean; readonly stdout: string; readonly stderr: string },
): { status: CommandStatus; reason: string | null; tests: TestCounts | null; refusals: ValidationCapability[] } {
  const output = `${run.stdout}\n${run.stderr}`;
  const refusals = environmentRefusals(output);
  const tests = parseTestCounts(output);
  if (run.timedOut) {
    return { status: "timed_out", reason: "The suite exceeded its time limit and was stopped.", tests, refusals };
  }
  if (refusals.length > 0) {
    return { status: "blocked", reason: `The validation environment refused: ${refusals.join(", ")}.`, tests, refusals };
  }
  if (run.exitCode !== 0) {
    return { status: "failed", reason: `Exited ${String(run.exitCode)}.`, tests, refusals };
  }
  if (script.startsWith("test:")) {
    if (tests === null || tests.tests === 0) {
      return { status: "failed", reason: "The suite exited 0 but reported no test results.", tests, refusals };
    }
    const notRun = tests.skipped + tests.todo + tests.cancelled;
    if (tests.fail > 0 || notRun > 0 || tests.pass !== tests.tests) {
      return {
        status: "failed",
        reason: `Not every test passed: ${tests.pass}/${tests.tests} passed, ${tests.skipped} skipped, ${tests.todo} todo, ${tests.cancelled} cancelled.`,
        tests,
        refusals,
      };
    }
  }
  return { status: "passed", reason: null, tests, refusals };
}

function planSuites(additional: readonly string[] | undefined): PlannedSuite[] {
  const suites: PlannedSuite[] = REQUIRED_VALIDATION_SUITES.map((suite) => ({ script: suite.script, required: true, requires: suite.requires }));
  const extra = additional ?? [];
  if (!Array.isArray(extra) || extra.length > 8) {
    throw new StageError("validation_incomplete", "at most 8 additional validation scripts are allowed.");
  }
  for (const script of extra) {
    if (typeof script !== "string" || !SCRIPT_NAME.test(script) || /^test:(live|git-integration)$/.test(script)) {
      throw new StageError("validation_incomplete", `validation script ${JSON.stringify(script)} is not an allowed offline npm script.`);
    }
    if (!suites.some((suite) => suite.script === script)) {
      suites.push({ script, required: true, requires: [] });
    }
  }
  return suites;
}

async function scriptsAt(clone: IsolatedClone, revision: string | null): Promise<Record<string, unknown>> {
  const text = revision === null
    ? await readFile(join(clone.path, "package.json"), "utf8")
    : await isolatedGit(clone.path, ["show", `${revision}:package.json`]);
  const manifest = JSON.parse(text) as { scripts?: unknown };
  const scripts = manifest.scripts;
  return scripts !== null && typeof scripts === "object" && !Array.isArray(scripts) ? (scripts as Record<string, unknown>) : {};
}

/**
 * `passed` needs every suite passed in a real environment. An isolated runner additionally needs its own evidence
 * verified and to be the operator's trusted runner; evidence that fails verification fails the validation.
 */
export function overallValidation(
  records: readonly ValidationCommandRecord[],
  info: ValidationEnvironmentInfo | null,
  attestation: ValidationAttestation | null = null,
): ValidationOverallStatus {
  if (records.some((record) => record.status === "failed" || record.status === "timed_out")) return "failed";
  if (records.some((record) => record.status === "blocked")) return "blocked";
  if (records.length === 0 || records.some((record) => record.status !== "passed")) return "incomplete";
  if (REQUIRED_VALIDATION_SCRIPTS.some((script) => !records.some((record) => record.script === script))) return "incomplete";
  if (attestation !== null && !attestation.verified) return "failed";
  if (info === null || !info.real || info.kind === "simulated" || records.some((record) => record.simulated)) return "simulated";
  if (info.kind === "isolated-runner" && !(attestation?.verified && attestation.real)) return "simulated";
  return "passed";
}

/**
 * Runs every planned suite and gives each an explicit outcome. Nothing is ever silently skipped: a suite the
 * environment cannot support is `blocked` with the missing capability, a suite the candidate lacks is `not_run`,
 * and a candidate that redefines a suite's script fails.
 */
async function runSuites(
  suites: readonly PlannedSuite[],
  clone: IsolatedClone,
  baseRevision: string,
  environment: ValidationEnvironment | null,
  blockedReason: string | null,
  timeoutMs: number,
  failedReason: string | null = null,
): Promise<ValidationCommandRecord[]> {
  const candidateScripts = await scriptsAt(clone, null);
  const baseScripts = await scriptsAt(clone, baseRevision).catch(() => ({}) as Record<string, unknown>);
  const records: ValidationCommandRecord[] = [];
  let interruptedAt: string | null = null;
  for (const suite of suites) {
    if (failedReason !== null) {
      records.push(commandRecord(suite, "failed", failedReason));
      continue;
    }
    if (blockedReason !== null || environment === null) {
      records.push(commandRecord(suite, "blocked", blockedReason ?? "No validation environment is available."));
      continue;
    }
    if (interruptedAt !== null) {
      records.push(commandRecord(suite, "not_run", `Not run: the validation environment was interrupted during ${interruptedAt}.`));
      continue;
    }
    const definition = candidateScripts[suite.script];
    if (typeof definition !== "string") {
      records.push(commandRecord(suite, "not_run", "The candidate's package.json has no such script."));
      continue;
    }
    if (definition !== baseScripts[suite.script]) {
      records.push(commandRecord(suite, "failed", "The candidate changes how this required suite runs; its script must match the base revision."));
      continue;
    }
    const missing = missingCapabilities(environment.info, suite.requires);
    if (missing.length > 0) {
      const details = missing.map((capability) => `${capability} (${environment.info.capabilities[capability].detail})`);
      records.push({ ...commandRecord(suite, "blocked", `This environment lacks ${details.join("; ")}.`), refusals: missing });
      continue;
    }
    const started = performance.now();
    let run: Awaited<ReturnType<ValidationEnvironment["run"]>>;
    try {
      run = await environment.run(suite.script, timeoutMs);
    } catch (error) {
      interruptedAt = suite.script;
      if (error instanceof EnvironmentFailedError) {
        records.push({
          ...commandRecord(suite, "failed", `The validation environment failed during this suite: ${reasonOf(error)}`),
          durationMs: Math.round(performance.now() - started),
        });
        continue;
      }
      records.push({
        ...commandRecord(suite, "blocked", `The validation environment stopped before this suite finished: ${reasonOf(error)}`),
        durationMs: Math.round(performance.now() - started),
      });
      continue;
    }
    const durationMs = Math.round(performance.now() - started);
    const outcome = classifySuiteRun(suite.script, run);
    const simulated = !environment.info.real || suite.requires.some((capability) => environment.info.capabilities[capability].basis === "simulated");
    records.push({
      ...commandRecord(suite, outcome.status, outcome.reason ?? ""),
      exitCode: run.exitCode,
      timedOut: run.timedOut,
      durationMs,
      stdoutBytes: Buffer.byteLength(run.stdout, "utf8"),
      stderrBytes: Buffer.byteLength(run.stderr, "utf8"),
      outputSha256: suiteOutputSha256(run.stdout, run.stderr),
      summary: summarize(run.stdout, run.stderr),
      reason: outcome.reason,
      tests: outcome.tests,
      refusals: outcome.refusals,
      simulated,
    });
  }
  return records;
}

/** The suite stage on its own, exactly as {@link validateApprovedPatch} runs it (used by the environment verifier). */
export async function runValidationSuites(
  clone: IsolatedClone,
  baseRevision: string,
  environment: ValidationEnvironment,
  timeoutMs: number,
): Promise<{ status: ValidationOverallStatus; commands: ValidationCommandRecord[] }> {
  const commands = await runSuites(planSuites(undefined), clone, baseRevision, environment, null, timeoutMs);
  return { status: overallValidation(commands, environment.info), commands };
}

function deniedPathsFor(repoRoot: string): string[] {
  const paths = [repoRoot, REPO_ROOT];
  const store = process.env.NIGHTWATCH_STORE_PATH?.trim();
  if (store) paths.push(dirname(resolve(store)));
  return [...new Set(paths.map((path) => resolve(path)))];
}

function describeOutcomes(records: readonly ValidationCommandRecord[], statuses: readonly CommandStatus[]): string {
  return records.filter((record) => statuses.includes(record.status)).map((record) => `${record.script} ${record.status}`).join(", ");
}

async function readApprovedPatch(loaded: LoadedPatchBinding): Promise<Buffer> {
  const file = await readRunFile(loaded.patchPath, MAX_PATCH_BYTES);
  const bytes = Buffer.from(file.text, "utf8");
  if (sha256(bytes) !== loaded.binding.patchSha256) {
    throw new StageError("patch_rejected", "the patch file no longer matches the hash recorded by the coding run.");
  }
  if (containsSecret(file.text)) {
    throw new StageError("patch_rejected", "the patch contains a secret-like value.");
  }
  return bytes;
}

async function writeValidationEvidence(result: Omit<PatchValidationResult, "evidencePath">, startedAt: string, runId: string): Promise<string> {
  const stamp = startedAt.replace(/[:.]/g, "-");
  const path = runsPath(`${stamp}-${runId.slice(-8)}-patch-validation-${result.status}.jsonl`);
  await mkdir(dirname(path), { recursive: true });
  const record = { type: "tirion.patch.validation", runId, startedAt, endedAt: new Date().toISOString(), ...result };
  await writeFile(path, `${JSON.stringify(record)}\n`, { flag: "wx", mode: 0o600 });
  await assertEvidenceHasNoSecrets(path);
  return path;
}

/**
 * Applies one human-approved Tirion patch to a fresh disposable clone, commits it on an isolated candidate branch,
 * and validates it locally. It never pushes, opens a pull request, merges, deploys, or writes the source checkout.
 */
export async function validateApprovedPatch(request: PatchValidationRequest): Promise<PatchValidationResult> {
  const startedAt = new Date().toISOString();
  const runId = `patchval_${randomUUID()}`;
  const store = request.approvalStore ?? {};
  let loaded: LoadedPatchBinding | null = null;
  let patchBytes: Buffer | null = null;
  let record: ApprovalRecord | null = null;
  let verified = false;
  let consumed = false;
  let rejection: ApprovalRejectionCode | null = null;
  let candidate: PatchValidationResult["candidate"] = null;
  let appliedFiles: string[] = [];
  let rejectedChanges: readonly string[] = [];
  let commands: ValidationCommandRecord[] = [];
  let dependencies: DependencyReport | null = null;
  let environmentInfo: PatchValidationResult["validation"]["environment"] = null;
  let preflight: EnvironmentPreflight | null = null;
  let attestation: ValidationAttestation | null = null;
  let validationStatus: ValidationOverallStatus = "not_run";
  let sonar: SonarRecheckResult | SonarNotChecked = { status: "not_checked", reason: "Sonar was not checked for this run." };
  let originalUnchanged: boolean | null = null;
  let cloneRemoved = false;
  let outputRemoved = false;
  const cleanupProblems: string[] = [];
  let environmentCleanupFailed = false;
  let status: PatchValidationStatus;
  let reason: string;

  const repoRoot = resolve(request.repoRoot);
  let before: CheckoutSnapshot | null = null;
  let clone: IsolatedClone | undefined;
  let environment: ValidationEnvironment | undefined;
  const environmentFactory = request.environment ?? localSeatbeltEnvironment;
  try {
    try {
      loaded = await loadPatchBinding(request.workflowEvidencePath);
    } catch (error) {
      throw new StageError("binding_rejected", reasonOf(error));
    }
    patchBytes = await readApprovedPatch(loaded);
    const suites = planSuites(request.additionalScripts);
    const structure = inspectPatchText(patchBytes.toString("utf8"), loaded.binding.allowedFiles);
    if (structure.problems.length > 0) {
      throw new StageError("patch_rejected", "the patch is not a plain in-scope edit of the approved files.", structure.problems);
    }
    if ((await localRepositoryName(repoRoot)) !== GITHUB_FULL_NAME) {
      throw new StageError("binding_rejected", `the source checkout's origin is not ${GITHUB_FULL_NAME}.`);
    }
    before = await snapshotCheckout(repoRoot);

    if (!request.approvalId) {
      throw new StageError("approval_required", "A human must approve this exact patch binding before it is applied.");
    }
    const lookup = patchApprovalLookup(loaded.binding, request.approvalId, { ...store, ...(request.now ? { now: request.now() } : {}) });
    const approvalStep = async <T>(step: () => Promise<T>): Promise<T> => {
      try {
        return await step();
      } catch (error) {
        if (error instanceof ApprovalRejectedError) {
          rejection = error.code;
          throw new StageError("approval_rejected", `Approval rejected (${error.code}): ${reasonOf(error)}`);
        }
        throw error;
      }
    };
    const codingEndedAt = loaded.codingEndedAt;
    record = await approvalStep(async () => {
      const found = (await verifyApproval(lookup)).record;
      assertApprovalPostdatesCoding(found, codingEndedAt);
      return found;
    });
    verified = true;
    if (environmentFactory.preflight) {
      preflight = await environmentFactory.preflight();
      if (preflight.status !== "passed") {
        const why = preflight.reason ?? "the validation environment failed preflight.";
        environmentInfo = { unavailable: why, details: preflight.details };
        commands = suites.map((suite) => commandRecord(suite, "blocked", why));
        validationStatus = "blocked";
        throw new StageError("validation_blocked", `Validation is blocked before anything was applied, and the approval was not consumed: ${why}`);
      }
    }
    await approvalStep(() => consumeApproval(lookup));
    consumed = true;
    patchBytes = await readApprovedPatch(loaded);

    clone = await createIsolatedClone(repoRoot, loaded.binding.revision);
    await assertCloneHasNoLocalState(clone);
    const applied = await applyApprovedPatch(clone, loaded, patchBytes);
    appliedFiles = applied.appliedFiles;
    candidate = applied.candidate;

    const timeoutMs = request.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
    let blockedReason: string | null = null;
    let failedReason: string | null = null;
    try {
      dependencies = await prepareDependencies(clone.path, request.dependencySource);
    } catch (error) {
      if (!(error instanceof DependencyError)) throw error;
      dependencies = {
        status: "rejected",
        code: error.code,
        problems: error.problems.map((problem) => redactSecrets(problem)),
        lockfileSha256: null,
        requiredPackages: 0,
        absentOptionalPackages: 0,
        treeSha256: null,
        copied: false,
      };
      blockedReason = `Dependencies rejected (${error.code}): ${reasonOf(error)}`;
    }
    if (blockedReason === null) {
      try {
        environment = await environmentFactory({
          clonePath: clone.path,
          deniedPaths: deniedPathsFor(repoRoot),
          readOnlyPaths: [join(clone.path, ".git")],
          timeoutMs,
          candidate: { revision: candidate.revision, tree: candidate.tree, baseRevision: candidate.baseRevision, patchSha256: loaded.binding.patchSha256 },
          dependencies,
          scripts: suites.map((suite) => suite.script),
        });
        environmentInfo = environment.info;
      } catch (error) {
        if (error instanceof EnvironmentFailedError) {
          environmentInfo = { unavailable: reasonOf(error), ...(error.details ? { details: error.details } : {}) };
          failedReason = `The validation environment failed: ${reasonOf(error)}`;
        } else if (error instanceof EnvironmentUnavailableError) {
          environmentInfo = { unavailable: reasonOf(error), ...(error.details ? { details: error.details } : {}) };
          blockedReason = `The validation environment is unavailable: ${reasonOf(error)}`;
        } else {
          throw error;
        }
      }
    }
    commands = await runSuites(suites, clone, loaded.binding.revision, environment ?? null, blockedReason, timeoutMs, failedReason);
    if (environment?.attest) {
      try {
        attestation = await environment.attest(commands);
      } catch (error) {
        attestation = { verified: false, real: false, problems: [`incomplete: ${reasonOf(error)}`], record: null };
      }
    }
    validationStatus = overallValidation(commands, environment?.info ?? null, attestation);
    const head = (await isolatedGit(clone.path, ["rev-parse", "HEAD"])).trim();
    const trackedChanges = (await isolatedGit(clone.path, ["status", "--porcelain=v1", "-uno"])).trim();
    if (head !== candidate.revision || trackedChanges.length > 0) {
      validationStatus = "failed";
      rejectedChanges = ["validation commands changed the candidate's commit or tracked files"];
    }

    if ((validationStatus === "passed" || validationStatus === "simulated") && request.sonar) {
      sonar = await checkCandidateSonar(
        { pullRequest: loaded.binding.pullRequest, candidateRevision: candidate.revision, originalIssueKey: loaded.binding.issueKey },
        request.sonar.get,
      );
    } else if (validationStatus === "passed" || validationStatus === "simulated") {
      sonar = { status: "not_checked", reason: "The candidate exists only in a local disposable clone; it has not been pushed, so SonarQube cannot have analysed it." };
    } else {
      sonar = { status: "not_checked", reason: "Local validation did not pass." };
    }

    if (validationStatus === "failed") {
      status = "validation_failed";
      const evidenceProblems = attestation && !attestation.verified ? attestation.problems : [];
      reason = rejectedChanges.length > 0
        ? rejectedChanges[0]!
        : describeOutcomes(commands, ["failed", "timed_out"])
          ? `Validation failed: ${describeOutcomes(commands, ["failed", "timed_out"])}.`
          : `Validation failed: the isolated runner's evidence was rejected (${evidenceProblems.join("; ")}).`;
    } else if (validationStatus === "blocked") {
      status = "validation_blocked";
      reason = `Validation is blocked, so the candidate is not validated: ${describeOutcomes(commands, ["blocked", "not_run"])}. ${blockedReason ?? commands.find((c) => c.status === "blocked")?.reason ?? ""}`.trim();
    } else if (validationStatus === "incomplete") {
      status = "validation_incomplete";
      reason = `Validation did not complete: ${describeOutcomes(commands, ["not_run"]) || "no commands ran"}.`;
    } else if (validationStatus === "simulated") {
      status = "validation_simulated";
      reason = `Every suite passed, but only under a simulated environment; the candidate is not validated. SonarQube status: ${sonar.status}.`;
    } else if (sonar.status === "passed") {
      status = "validated";
      reason = "The approved patch applied cleanly, every validation command passed, and SonarQube's analysis of the candidate commit passed.";
    } else {
      status = "locally_validated";
      reason = `The approved patch applied cleanly and every validation command passed; SonarQube status: ${sonar.status}.`;
    }
  } catch (error) {
    if (error instanceof StageError) {
      status = error.status;
      reason = error.message;
      if (error.rejectedChanges.length > 0) rejectedChanges = error.rejectedChanges;
    } else if (error instanceof PatchBindingError) {
      status = "binding_rejected";
      reason = reasonOf(error);
    } else {
      status = consumed && validationStatus === "not_run" && candidate === null ? "apply_failed" : "error";
      reason = reasonOf(error);
    }
    if (status === "validation_incomplete" && validationStatus === "not_run" && candidate !== null) {
      validationStatus = "incomplete";
    }
  } finally {
    try {
      await environment?.dispose();
      outputRemoved = true;
    } catch (error) {
      environmentCleanupFailed = true;
      cleanupProblems.push(`validation environment cleanup failed: ${reasonOf(error)}`);
    }
    if (clone) {
      try {
        await removeIsolatedClone(clone);
        cloneRemoved = true;
      } catch (error) {
        cleanupProblems.push(`clone removal failed: ${reasonOf(error)}`);
      }
    } else {
      cloneRemoved = true;
    }
    if (before) {
      try {
        assertCheckoutUnchanged(before, await snapshotCheckout(repoRoot), `Checkout ${repoRoot} changed during patch validation`);
        originalUnchanged = true;
      } catch (error) {
        originalUnchanged = false;
        cleanupProblems.push(reasonOf(error));
      }
    }
  }

  if (environmentCleanupFailed && validationStatus !== "not_run" && validationStatus !== "failed") {
    validationStatus = "failed";
    status = "validation_failed";
    reason = `Validation failed: the validation environment could not prove it was cleaned up (${cleanupProblems.join("; ")}).`;
  }
  if (originalUnchanged === false || cleanupProblems.length > 0) {
    if (status === "validated" || status === "locally_validated") {
      status = "error";
      reason = `Validation ran, but cleanup or the original-checkout check failed: ${cleanupProblems.join("; ")}`;
    }
  }

  const result: Omit<PatchValidationResult, "evidencePath"> = {
    status,
    reason,
    approval: {
      required: true,
      approvalId: request.approvalId ?? null,
      verified,
      consumed,
      rejection,
      actor: record?.actor ?? null,
      createdAt: record?.createdAt ?? null,
      taskHash: record?.taskHash ?? null,
    },
    binding: loaded?.binding ?? null,
    patch: {
      path: loaded?.patchPath ?? null,
      sha256: patchBytes ? sha256(patchBytes) : null,
      bytes: patchBytes?.length ?? null,
    },
    candidate,
    appliedFiles,
    rejectedChanges,
    validation: { status: validationStatus, commands, dependencies, environment: environmentInfo, preflight, attestation },
    sonar,
    original: { repoRoot, unchanged: originalUnchanged },
    cleanup: { cloneRemoved, outputRemoved, problems: cleanupProblems },
    pushed: false,
    prOpened: false,
    merged: false,
    deployed: false,
  };
  const evidencePath = await writeValidationEvidence(result, startedAt, runId);
  return { ...result, evidencePath };
}
