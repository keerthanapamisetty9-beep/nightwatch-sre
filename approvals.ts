import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { chmod, lstat, mkdir, open, readFile, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { compareCodeUnits } from "./compare.js";
import { containsSecret } from "./credentials.js";
import {
  APPROVAL_HOME,
  DEFAULT_APPROVAL_KEY_PATH,
  DEFAULT_APPROVAL_STORE,
} from "./tirion-sandbox.js";

export { APPROVAL_HOME, DEFAULT_APPROVAL_KEY_PATH, DEFAULT_APPROVAL_STORE };
export const APPROVAL_SCHEMA = "nightwatch-tirion-approval/v2";
export const HUMAN_CONFIRMATION = "I APPROVE THIS TASK";
export const LEGACY_REPO_APPROVAL_STORE = join("runs", "approvals");
export const DEFAULT_TTL_SECONDS = 3600;

const BLOCKED_ACTORS = new Set([
  "omega",
  "tirion",
  "nightwatch",
  "nightwatch-sre",
  "agent",
  "model",
  "system",
  "auto",
  "bot",
  "assistant",
  "self",
  "runtime",
  "worker",
]);

export type ApprovalRejectionCode =
  | "missing"
  | "expired"
  | "altered"
  | "reused"
  | "mismatched"
  | "malformed"
  | "storage"
  | "self_approve"
  | "not_human"
  | "invalid_request";

export class ApprovalRejectedError extends Error {
  readonly code: ApprovalRejectionCode;
  readonly approvalId?: string;

  constructor(code: ApprovalRejectionCode, message: string, approvalId?: string) {
    super(message);
    this.name = "ApprovalRejectedError";
    this.code = code;
    this.approvalId = approvalId;
  }
}

export interface HumanApprovalRequest {
  readonly actor: string;
  readonly createdBy: string;
  readonly humanConfirmation: string;
  readonly task: string;
  readonly worktreeId: string;
  readonly scope: readonly string[];
  readonly ttlSeconds?: number;
  readonly now?: Date;
  readonly storeDir?: string;
  readonly keyPath?: string;
}

export interface ApprovalLookup {
  readonly approvalId: string;
  readonly task: string;
  readonly worktreeId: string;
  readonly scope: readonly string[];
  readonly now?: Date;
  readonly storeDir?: string;
  readonly keyPath?: string;
}

export interface ApprovalRecord {
  readonly schema: typeof APPROVAL_SCHEMA;
  readonly id: string;
  readonly decision: "approve";
  readonly actor: string;
  readonly createdBy: "human";
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly task: string;
  readonly taskHash: string;
  readonly worktreeId: string;
  readonly scope: readonly string[];
  readonly oneTimeUse: true;
  readonly mac: string;
}

export interface VerifiedApproval {
  readonly record: ApprovalRecord;
  readonly consumed: boolean;
}

function nowDate(now?: Date): Date {
  return now ?? new Date();
}

function asNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new ApprovalRejectedError("malformed", `Approval record is missing ${field}.`);
  }
  return value;
}

export function hashTask(task: string): string {
  return createHash("sha256").update(task, "utf8").digest("hex");
}

export function normalizeScope(scope: readonly string[]): string[] {
  const values = scope.map((item) => item.trim()).filter((item) => item.length > 0);
  if (values.length === 0) {
    throw new ApprovalRejectedError("invalid_request", "Approval scope must name at least one permitted action.");
  }
  return [...new Set(values)].sort(compareCodeUnits);
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort(compareCodeUnits);
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}

function macPayload(record: Omit<ApprovalRecord, "mac">, key: Buffer): string {
  return createHmac("sha256", key).update(canonicalJson(record), "utf8").digest("hex");
}

function macMatches(expectedHex: string, actualHex: string): boolean {
  const expected = Buffer.from(expectedHex, "hex");
  const actual = Buffer.from(actualHex, "hex");
  return expected.length === actual.length && expected.length > 0 && timingSafeEqual(expected, actual);
}

function keyPath(path?: string): string {
  return path ?? DEFAULT_APPROVAL_KEY_PATH;
}

function storeDir(path?: string): string {
  const resolved = resolve(path ?? DEFAULT_APPROVAL_STORE);
  const repoRoot = resolve(".");
  const legacy = resolve(LEGACY_REPO_APPROVAL_STORE);
  if (resolved === legacy || resolved.startsWith(`${legacy}${sep}`)) {
    throw new ApprovalRejectedError(
      "storage",
      "Repository-local approval records are not accepted after migration.",
    );
  }
  if (resolved === repoRoot || resolved.startsWith(`${repoRoot}${sep}`)) {
    throw new ApprovalRejectedError(
      "storage",
      "Approval store must stay outside the repository.",
    );
  }
  return resolved;
}

function containedPath(store: string, fileName: string, approvalId?: string): string {
  if (fileName.includes("/") || fileName.includes("\\") || fileName.includes("..") || isAbsolute(fileName)) {
    throw new ApprovalRejectedError("malformed", "Approval path is unsafe.", approvalId);
  }
  const target = resolve(store, fileName);
  const prefix = store.endsWith(sep) ? store : `${store}${sep}`;
  if (target !== store && !target.startsWith(prefix)) {
    throw new ApprovalRejectedError("malformed", "Approval path escaped the store directory.", approvalId);
  }
  return target;
}

function recordPath(id: string, dir?: string): string {
  return containedPath(storeDir(dir), `${id}.json`, id);
}

function consumedPath(id: string, dir?: string): string {
  return containedPath(storeDir(dir), `${id}.consumed`, id);
}

function assertSafeId(id: string): void {
  if (!/^approval_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    throw new ApprovalRejectedError("malformed", "Approval id is malformed.", id);
  }
}

async function assertNotSymlink(path: string, approvalId?: string): Promise<void> {
  try {
    const info = await lstat(path);
    if (info.isSymbolicLink()) {
      throw new ApprovalRejectedError("storage", "Approval storage refused a symbolic link.", approvalId);
    }
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "ENOENT") {
      return;
    }
    throw new ApprovalRejectedError("storage", "Approval storage could not be inspected.", approvalId);
  }
}

async function assertUnaliasedFile(path: string, approvalId?: string): Promise<void> {
  await assertNotSymlink(path, approvalId);
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      throw new ApprovalRejectedError("storage", "Approval storage path is not a regular file.", approvalId);
    }
    if (info.nlink !== 1) {
      throw new ApprovalRejectedError(
        "storage",
        "Approval storage refused a hardlinked file.",
        approvalId,
      );
    }
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "ENOENT") {
      return;
    }
    throw new ApprovalRejectedError("storage", "Approval storage could not be inspected.", approvalId);
  }
}

async function assertInsideStore(path: string, store: string, approvalId?: string): Promise<void> {
  try {
    const realStore = await realpath(store);
    const realTarget = await realpath(path);
    const prefix = realStore.endsWith(sep) ? realStore : `${realStore}${sep}`;
    if (realTarget !== realStore && !realTarget.startsWith(prefix)) {
      throw new ApprovalRejectedError("storage", "Approval storage resolved outside the store directory.", approvalId);
    }
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "ENOENT") {
      return;
    }
    throw new ApprovalRejectedError("storage", "Approval storage path could not be resolved.", approvalId);
  }
}

function assertInteractiveHuman(): void {
  if (stdin.isTTY !== true || stdout.isTTY !== true) {
    throw new ApprovalRejectedError(
      "not_human",
      "Approval creation requires an interactive human terminal. Omega and Tirion cannot approve apply mode.",
    );
  }
}

export function assertHumanIdentity(request: HumanApprovalRequest): void {
  // createdBy, source env, and the confirmation phrase are caller-supplied.
  // They are checked as defense in depth, not as proof of a human.
  const source = process.env.NIGHTWATCH_APPROVAL_SOURCE?.trim().toLowerCase();
  if (source && source !== "human") {
    throw new ApprovalRejectedError(
      "self_approve",
      "Omega and Tirion cannot create or grant their own approval.",
    );
  }
  const actor = request.actor.trim().toLowerCase();
  const createdBy = request.createdBy.trim().toLowerCase();
  if (createdBy !== "human") {
    throw new ApprovalRejectedError(
      "not_human",
      "Only a human can create an approval record. Omega and Tirion cannot approve apply mode.",
    );
  }
  if (BLOCKED_ACTORS.has(actor) || actor.includes("omega") || actor.includes("tirion")) {
    throw new ApprovalRejectedError(
      "self_approve",
      "Omega and Tirion cannot create or grant their own approval.",
    );
  }
  if (request.humanConfirmation !== HUMAN_CONFIRMATION) {
    throw new ApprovalRejectedError(
      "not_human",
      "Human confirmation phrase is missing or incorrect.",
    );
  }
  if (request.actor.trim().length === 0) {
    throw new ApprovalRejectedError("invalid_request", "Human actor is required.");
  }
}

function assertHumanCreator(request: HumanApprovalRequest): void {
  assertHumanIdentity(request);
  assertInteractiveHuman();
}

export async function promptHumanConfirmation(): Promise<string> {
  assertInteractiveHuman();
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const typed = await rl.question(`Type ${HUMAN_CONFIRMATION} to approve this exact task: `);
    return typed.trim();
  } finally {
    rl.close();
  }
}

async function loadApprovalKey(options: {
  readonly keyPath?: string;
  readonly createIfMissing: boolean;
}): Promise<Buffer> {
  const path = resolve(keyPath(options.keyPath));
  await assertNotSymlink(path);
  await assertNotSymlink(dirname(path));
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      throw new ApprovalRejectedError("storage", "Approval integrity key is not a regular file.");
    }
    if (info.nlink !== 1) {
      throw new ApprovalRejectedError("storage", "Approval integrity key is hardlinked.");
    }
    if ((info.mode & 0o077) !== 0) {
      throw new ApprovalRejectedError(
        "storage",
        "Approval integrity key permissions are too open.",
      );
    }
    const raw = (await readFile(path, "utf8")).trim();
    if (!/^[0-9a-f]{64}$/i.test(raw)) {
      throw new ApprovalRejectedError("storage", "Approval integrity key is malformed.");
    }
    return Buffer.from(raw, "hex");
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code !== "ENOENT") {
      throw new ApprovalRejectedError("storage", "Approval integrity key could not be read.");
    }
    if (!options.createIfMissing) {
      throw new ApprovalRejectedError("storage", "Approval integrity key is missing.");
    }
  }

  const secret = randomBytes(32).toString("hex");
  try {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    await chmod(dirname(path), 0o700);
    await writeFile(path, `${secret}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await chmod(path, 0o600);
  } catch (error) {
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "EEXIST") {
      return loadApprovalKey({ keyPath: options.keyPath, createIfMissing: false });
    }
    throw new ApprovalRejectedError("storage", "Approval integrity key could not be created.");
  }
  return Buffer.from(secret, "hex");
}

function assertNoSecretFields(values: readonly string[]): void {
  for (const value of values) {
    if (containsSecret(value)) {
      throw new ApprovalRejectedError(
        "invalid_request",
        "Refusing to write an approval record that contains a credential value.",
      );
    }
  }
}

async function parseRecord(raw: string, approvalId: string, key: Buffer): Promise<ApprovalRecord> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new ApprovalRejectedError("malformed", "Approval record is not valid JSON.", approvalId);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ApprovalRejectedError("malformed", "Approval record is not a JSON object.", approvalId);
  }
  const value = parsed as Record<string, unknown>;
  if (value.schema !== APPROVAL_SCHEMA) {
    throw new ApprovalRejectedError("malformed", "Approval record schema is missing or unsupported.", approvalId);
  }
  if (value.decision !== "approve") {
    throw new ApprovalRejectedError("malformed", "Approval record decision must be approve.", approvalId);
  }
  if (value.createdBy !== "human") {
    throw new ApprovalRejectedError(
      "not_human",
      "Approval record was not created by a human.",
      approvalId,
    );
  }
  if (value.oneTimeUse !== true) {
    throw new ApprovalRejectedError("malformed", "Approval record must be one-time-use.", approvalId);
  }
  if (!Array.isArray(value.scope) || value.scope.some((item) => typeof item !== "string")) {
    throw new ApprovalRejectedError("malformed", "Approval record scope is malformed.", approvalId);
  }
  let scope: string[];
  try {
    scope = normalizeScope(value.scope as string[]);
  } catch {
    throw new ApprovalRejectedError("malformed", "Approval record scope is malformed.", approvalId);
  }
  const recordWithoutMac: Omit<ApprovalRecord, "mac"> = {
    schema: APPROVAL_SCHEMA,
    id: asNonEmptyString(value.id, "id"),
    decision: "approve",
    actor: asNonEmptyString(value.actor, "actor"),
    createdBy: "human",
    createdAt: asNonEmptyString(value.createdAt, "createdAt"),
    expiresAt: asNonEmptyString(value.expiresAt, "expiresAt"),
    task: asNonEmptyString(value.task, "task"),
    taskHash: asNonEmptyString(value.taskHash, "taskHash"),
    worktreeId: asNonEmptyString(value.worktreeId, "worktreeId"),
    scope,
    oneTimeUse: true,
  };
  if (recordWithoutMac.id !== approvalId) {
    throw new ApprovalRejectedError("altered", "Approval record id does not match the requested id.", approvalId);
  }
  const actor = recordWithoutMac.actor.trim().toLowerCase();
  if (BLOCKED_ACTORS.has(actor) || actor.includes("omega") || actor.includes("tirion")) {
    throw new ApprovalRejectedError(
      "self_approve",
      "Approval record actor is not a human identity.",
      approvalId,
    );
  }
  if (recordWithoutMac.taskHash !== hashTask(recordWithoutMac.task)) {
    throw new ApprovalRejectedError("altered", "Approval record task hash does not match the task.", approvalId);
  }
  const mac = asNonEmptyString(value.mac, "mac");
  if (!macMatches(mac, macPayload(recordWithoutMac, key))) {
    throw new ApprovalRejectedError("altered", "Approval record integrity check failed.", approvalId);
  }
  if (Number.isNaN(Date.parse(recordWithoutMac.createdAt)) || Number.isNaN(Date.parse(recordWithoutMac.expiresAt))) {
    throw new ApprovalRejectedError("malformed", "Approval record timestamps are invalid.", approvalId);
  }
  return { ...recordWithoutMac, mac };
}

async function readTextOrReject(path: string, approvalId: string, missingCode: ApprovalRejectionCode): Promise<string> {
  await assertUnaliasedFile(path, approvalId);
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      throw new ApprovalRejectedError("storage", `Approval storage path is not a regular file for ${approvalId}.`, approvalId);
    }
    if (info.nlink !== 1) {
      throw new ApprovalRejectedError("storage", "Approval storage refused a hardlinked file.", approvalId);
    }
    return await readFile(path, "utf8");
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "ENOENT") {
      throw new ApprovalRejectedError(missingCode, `Approval ${approvalId} is missing.`, approvalId);
    }
    throw new ApprovalRejectedError(
      "storage",
      `Approval storage could not be read for ${approvalId}.`,
      approvalId,
    );
  }
}

async function isConsumed(approvalId: string, dir?: string): Promise<boolean> {
  const path = consumedPath(approvalId, dir);
  await assertUnaliasedFile(path, approvalId);
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      throw new ApprovalRejectedError(
        "storage",
        `Approval consumption state is not a regular file for ${approvalId}.`,
        approvalId,
      );
    }
    if (info.nlink !== 1) {
      throw new ApprovalRejectedError(
        "storage",
        "Approval storage refused a hardlinked file.",
        approvalId,
      );
    }
    return true;
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "ENOENT") {
      return false;
    }
    throw new ApprovalRejectedError(
      "storage",
      `Approval consumption state could not be read for ${approvalId}.`,
      approvalId,
    );
  }
}

function scopesEqual(left: readonly string[], right: readonly string[]): boolean {
  const a = normalizeScope(left);
  const b = normalizeScope(right);
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function assertLookupMatches(record: ApprovalRecord, lookup: ApprovalLookup): void {
  const now = nowDate(lookup.now);
  if (now.getTime() >= Date.parse(record.expiresAt)) {
    throw new ApprovalRejectedError("expired", `Approval ${record.id} has expired.`, record.id);
  }
  if (record.task !== lookup.task || record.taskHash !== hashTask(lookup.task)) {
    throw new ApprovalRejectedError("mismatched", "Approval task does not match the requested task.", record.id);
  }
  if (record.worktreeId !== lookup.worktreeId) {
    throw new ApprovalRejectedError(
      "mismatched",
      "Approval worktree identifier does not match the requested worktree.",
      record.id,
    );
  }
  if (!scopesEqual(record.scope, lookup.scope)) {
    throw new ApprovalRejectedError(
      "mismatched",
      "Approval scope does not match the requested permitted scope.",
      record.id,
    );
  }
}

export async function createHumanApproval(request: HumanApprovalRequest): Promise<ApprovalRecord> {
  assertHumanCreator(request);
  const task = request.task.trim();
  const worktreeId = request.worktreeId.trim();
  if (task.length === 0) {
    throw new ApprovalRejectedError("invalid_request", "Approval task is required.");
  }
  if (worktreeId.length === 0) {
    throw new ApprovalRejectedError("invalid_request", "Worktree identifier is required.");
  }
  const scope = normalizeScope(request.scope);
  const ttlSeconds = request.ttlSeconds ?? DEFAULT_TTL_SECONDS;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new ApprovalRejectedError("invalid_request", "Approval expiry must be a positive number of seconds.");
  }
  assertNoSecretFields([request.actor, task, worktreeId, ...scope]);

  const createdAtDate = nowDate(request.now);
  const createdAt = createdAtDate.toISOString();
  const expiresAt = new Date(createdAtDate.getTime() + ttlSeconds * 1000).toISOString();
  const withoutMac: Omit<ApprovalRecord, "mac"> = {
    schema: APPROVAL_SCHEMA,
    id: `approval_${randomUUID()}`,
    decision: "approve",
    actor: request.actor.trim(),
    createdBy: "human",
    createdAt,
    expiresAt,
    task,
    taskHash: hashTask(task),
    worktreeId,
    scope,
    oneTimeUse: true,
  };
  const key = await loadApprovalKey({ keyPath: request.keyPath, createIfMissing: true });
  const record: ApprovalRecord = {
    ...withoutMac,
    mac: macPayload(withoutMac, key),
  };

  const dir = storeDir(request.storeDir);
  const path = recordPath(record.id, dir);
  try {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await assertNotSymlink(dir);
    await assertNotSymlink(path, record.id);
    await writeFile(path, `${JSON.stringify(record, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    throw new ApprovalRejectedError("storage", "Approval record could not be stored.");
  }
  return record;
}

export async function loadApprovalRecord(
  approvalId: string,
  dir?: string,
  approvalKeyPath?: string,
): Promise<ApprovalRecord> {
  assertSafeId(approvalId);
  const store = storeDir(dir);
  await assertNotSymlink(store, approvalId);
  const path = recordPath(approvalId, store);
  await assertInsideStore(path, store, approvalId);
  const key = await loadApprovalKey({ keyPath: approvalKeyPath, createIfMissing: false });
  const raw = await readTextOrReject(path, approvalId, "missing");
  return parseRecord(raw, approvalId, key);
}

export async function verifyApproval(lookup: ApprovalLookup): Promise<VerifiedApproval> {
  const record = await loadApprovalRecord(lookup.approvalId, lookup.storeDir, lookup.keyPath);
  if (await isConsumed(record.id, lookup.storeDir)) {
    throw new ApprovalRejectedError("reused", `Approval ${record.id} has already been used.`, record.id);
  }
  assertLookupMatches(record, lookup);
  return { record, consumed: false };
}

export async function consumeApproval(lookup: ApprovalLookup): Promise<VerifiedApproval> {
  const verified = await verifyApproval(lookup);
  const consumedAt = nowDate(lookup.now).toISOString();
  const store = storeDir(lookup.storeDir);
  const path = consumedPath(verified.record.id, store);
  try {
    await mkdir(store, { recursive: true, mode: 0o700 });
    await assertNotSymlink(store, verified.record.id);
    await assertNotSymlink(path, verified.record.id);
    const handle = await open(path, "wx", 0o600);
    try {
      await handle.writeFile(
        `${JSON.stringify({ approvalId: verified.record.id, consumedAt, state: "consumed" })}\n`,
        "utf8",
      );
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    const code = error && typeof error === "object" && "code" in error ? String(error.code) : "";
    if (code === "EEXIST") {
      throw new ApprovalRejectedError(
        "reused",
        `Approval ${verified.record.id} has already been used.`,
        verified.record.id,
      );
    }
    throw new ApprovalRejectedError(
      "storage",
      `Approval ${verified.record.id} could not be marked used.`,
      verified.record.id,
    );
  }

  // Re-check binding after the exclusive consume marker exists. A failed
  // re-check leaves the approval consumed so it cannot be reused ambiguously.
  const again = await loadApprovalRecord(verified.record.id, lookup.storeDir, lookup.keyPath);
  assertLookupMatches(again, lookup);
  return { record: again, consumed: true };
}

export function approvalRecordPath(approvalId: string, dir?: string): string {
  assertSafeId(approvalId);
  return recordPath(approvalId, dir);
}
