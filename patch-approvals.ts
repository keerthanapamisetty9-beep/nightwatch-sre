import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { isAbsolute, resolve, sep } from "node:path";
import { compareCodeUnits } from "./compare.js";
import {
  ApprovalRejectedError,
  createHumanApproval,
  type ApprovalLookup,
  type ApprovalRecord,
} from "./approvals.js";
import { runsDir } from "./run-paths.js";
import { GITHUB_FULL_NAME, parsePullRequestKey } from "./sonar-tools.js";

/** The only scope a patch approval grants: apply this exact patch in a disposable clone and validate it locally. */
export const PATCH_APPROVAL_SCOPE = "tirion.patch.apply-validate";
export const PATCH_BINDING_SCHEMA = "nightwatch-patch-binding/v1";
const SHA256 = /^[0-9a-f]{64}$/;
const GIT_SHA = /^[0-9a-f]{40}$/;
const RUN_ID = /^run_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_EVIDENCE_BYTES = 1024 * 1024;

/** Everything a patch approval binds. Any change to any field makes an existing approval stop matching. */
export interface PatchBinding {
  readonly schema: typeof PATCH_BINDING_SCHEMA;
  readonly repository: string;
  readonly pullRequest: string;
  readonly issueKey: string;
  readonly rule: string;
  readonly revision: string;
  readonly allowedFiles: readonly string[];
  readonly codingRunId: string;
  readonly patchSha256: string;
}

export interface LoadedPatchBinding {
  readonly binding: PatchBinding;
  readonly patchPath: string;
  readonly workerEvidencePath: string;
  readonly workflowEvidencePath: string;
  /** When the coding run finished; approvals created before this cannot be for this patch. */
  readonly codingEndedAt: string;
}

export class PatchBindingError extends Error {
  constructor(message: string) {
    super(`Patch binding refused: ${message}`);
    this.name = "PatchBindingError";
  }
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort(compareCodeUnits).map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}

export function assertPatchBinding(binding: PatchBinding): PatchBinding {
  const fail = (message: string): never => {
    throw new PatchBindingError(message);
  };
  if (binding.schema !== PATCH_BINDING_SCHEMA) fail("unsupported binding schema.");
  if (binding.repository !== GITHUB_FULL_NAME) fail(`repository must be ${GITHUB_FULL_NAME}.`);
  parsePullRequestKey(binding.pullRequest);
  if (typeof binding.issueKey !== "string" || !/^[A-Za-z0-9_.:-]{1,200}$/.test(binding.issueKey)) fail("issue key is malformed.");
  if (typeof binding.rule !== "string" || !/^[A-Za-z0-9_.:-]{1,200}$/.test(binding.rule)) fail("rule is malformed.");
  if (!GIT_SHA.test(binding.revision)) fail("revision must be a 40-character commit SHA.");
  if (!RUN_ID.test(binding.codingRunId)) fail("coding run id is malformed.");
  if (!SHA256.test(binding.patchSha256)) fail("patch hash must be a SHA-256 hex digest.");
  if (!Array.isArray(binding.allowedFiles) || binding.allowedFiles.length === 0 || binding.allowedFiles.some((file) => typeof file !== "string" || file.length === 0)) {
    fail("allowed files are missing.");
  }
  const sorted = [...new Set(binding.allowedFiles)].sort(compareCodeUnits);
  if (sorted.length !== binding.allowedFiles.length || sorted.some((file, index) => file !== binding.allowedFiles[index])) {
    fail("allowed files must be unique and sorted.");
  }
  return binding;
}

/**
 * The exact approval task for a patch. It is hashed and MAC-protected by the existing approval system, so the
 * approval matches only this patch hash, issue, revision, file list, coding run, pull request, and repository.
 */
export function patchApprovalTask(binding: PatchBinding): string {
  assertPatchBinding(binding);
  return [
    `Apply and locally validate NightWatch candidate patch sha256:${binding.patchSha256}`,
    `for SonarQube issue ${binding.issueKey} (${binding.rule}) on ${binding.repository} pull request ${binding.pullRequest} at ${binding.revision}.`,
    "No push, pull request, merge, or deployment is approved.",
    `Binding: ${canonicalJson(binding)}`,
  ].join(" ");
}

export function patchApprovalLookup(
  binding: PatchBinding,
  approvalId: string,
  options: { readonly now?: Date; readonly storeDir?: string; readonly keyPath?: string } = {},
): ApprovalLookup {
  return {
    approvalId,
    task: patchApprovalTask(binding),
    worktreeId: binding.codingRunId,
    scope: [PATCH_APPROVAL_SCOPE],
    ...options,
  };
}

/** Records created before the coding run finished cannot be approvals of its patch, whatever they bind. */
export function assertApprovalPostdatesCoding(record: ApprovalRecord, codingEndedAt: string): void {
  const created = Date.parse(record.createdAt);
  const ended = Date.parse(codingEndedAt);
  if (Number.isNaN(created) || Number.isNaN(ended) || created < ended) {
    throw new ApprovalRejectedError("mismatched", "Approval predates the coding run it claims to approve.", record.id);
  }
}

export async function createPatchApproval(request: {
  readonly actor: string;
  readonly humanConfirmation: string;
  readonly binding: PatchBinding;
  readonly ttlSeconds?: number;
  readonly now?: Date;
  readonly storeDir?: string;
  readonly keyPath?: string;
}): Promise<ApprovalRecord> {
  return createHumanApproval({
    actor: request.actor,
    createdBy: "human",
    humanConfirmation: request.humanConfirmation,
    task: patchApprovalTask(request.binding),
    worktreeId: request.binding.codingRunId,
    scope: [PATCH_APPROVAL_SCOPE],
    ...(request.ttlSeconds !== undefined ? { ttlSeconds: request.ttlSeconds } : {}),
    ...(request.now ? { now: request.now } : {}),
    ...(request.storeDir ? { storeDir: request.storeDir } : {}),
    ...(request.keyPath ? { keyPath: request.keyPath } : {}),
  });
}

/** Reads one regular, unlinked, bounded file that must resolve inside the current run storage. */
export async function readRunFile(path: string, maxBytes = MAX_EVIDENCE_BYTES): Promise<{ path: string; text: string }> {
  if (typeof path !== "string" || !isAbsolute(path)) {
    throw new PatchBindingError("run storage paths must be absolute.");
  }
  const root = await realpath(resolve(runsDir()));
  const info = await lstat(path).catch(() => null);
  if (!info || info.isSymbolicLink() || !info.isFile()) {
    throw new PatchBindingError(`not a regular file: ${path}`);
  }
  const real = await realpath(path);
  if (!real.startsWith(`${root}${sep}`)) {
    throw new PatchBindingError(`file is outside run storage: ${path}`);
  }
  const handle = await open(real, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.nlink !== 1 || stats.size > maxBytes) {
      throw new PatchBindingError(`file is linked, irregular, or too large: ${path}`);
    }
    return { path: real, text: await handle.readFile("utf8") };
  } finally {
    await handle.close();
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function singleJsonLine(text: string, label: string): Record<string, unknown> {
  const lines = text.split("\n").filter((line) => line.trim().length > 0);
  if (lines.length !== 1) {
    throw new PatchBindingError(`${label} must contain exactly one record.`);
  }
  try {
    const record = asRecord(JSON.parse(lines[0]!) as unknown);
    if (record) return record;
  } catch {
    // Reported below.
  }
  throw new PatchBindingError(`${label} is not a JSON object.`);
}

/**
 * Builds the binding from a Stage 2 workflow evidence record and the Stage 1 worker evidence it points to. Both must
 * agree, describe a ready, unapplied patch, and live in the current run storage.
 */
export async function loadPatchBinding(workflowEvidencePath: string): Promise<LoadedPatchBinding> {
  const workflowFile = await readRunFile(workflowEvidencePath);
  const workflow = singleJsonLine(workflowFile.text, "Sonar coding evidence");
  const coding = asRecord(workflow.coding);
  const repository = asRecord(coding?.repository);
  const issue = asRecord(coding?.issue);
  const tirion = asRecord(coding?.tirion);
  if (workflow.type !== "sonar.coding.workflow" || workflow.applied !== false || workflow.pushed !== false || workflow.merged !== false) {
    throw new PatchBindingError("Sonar coding evidence is not an unapplied coding workflow record.");
  }
  if (!coding || coding.status !== "changes_ready" || coding.readyForReview !== true || coding.applied !== false || coding.approvalConsumed !== false) {
    throw new PatchBindingError("the coding outcome is not a patch ready for review.");
  }
  if (typeof coding.evidencePath !== "string" || typeof coding.patchPath !== "string") {
    throw new PatchBindingError("the coding outcome does not name its worker evidence and patch.");
  }

  const workerFile = await readRunFile(coding.evidencePath);
  const worker = singleJsonLine(workerFile.text, "Tirion coding evidence");
  const workerIssue = asRecord(worker.issue);
  const workerDiff = asRecord(worker.diff);
  if (worker.type !== "tirion.code" || worker.status !== "changes_ready" || worker.applied !== false || worker.pushed !== false) {
    throw new PatchBindingError("Tirion coding evidence is not an unapplied ready patch.");
  }
  if (asRecord(worker.original)?.unchanged !== true) {
    throw new PatchBindingError("Tirion coding evidence does not show the source checkout unchanged.");
  }
  const mismatches = [
    worker.runId !== tirion?.runId && "coding run id",
    worker.revision !== repository?.verifiedRevision && "revision",
    workerIssue?.key !== issue?.key && "issue key",
    workerIssue?.rule !== issue?.rule && "rule",
    workerDiff?.patchSha256 !== coding.patchSha256 && "patch hash",
    worker.patchPath !== coding.patchPath && "patch path",
    repository?.pullRequest !== workflow.pullRequest && "pull request",
    workflow.repository !== GITHUB_FULL_NAME && "repository",
    repository?.name !== GITHUB_FULL_NAME && "repository",
  ].filter((entry): entry is string => typeof entry === "string");
  if (mismatches.length > 0) {
    throw new PatchBindingError(`Sonar coding and Tirion coding evidence disagree on ${[...new Set(mismatches)].join(", ")}.`);
  }
  if (!Array.isArray(worker.allowedFiles) || typeof worker.endedAt !== "string") {
    throw new PatchBindingError("Tirion coding evidence is missing its allowed files or end time.");
  }

  const binding = assertPatchBinding({
    schema: PATCH_BINDING_SCHEMA,
    repository: GITHUB_FULL_NAME,
    pullRequest: String(workflow.pullRequest),
    issueKey: String(workerIssue?.key),
    rule: String(workerIssue?.rule),
    revision: String(worker.revision),
    allowedFiles: [...(worker.allowedFiles as string[])].sort(compareCodeUnits),
    codingRunId: String(worker.runId),
    patchSha256: String(workerDiff?.patchSha256),
  });
  return {
    binding,
    patchPath: coding.patchPath,
    workerEvidencePath: workerFile.path,
    workflowEvidencePath: workflowFile.path,
    codingEndedAt: worker.endedAt,
  };
}
