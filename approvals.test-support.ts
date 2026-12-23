import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { chmod, lstat, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { compareCodeUnits } from "./compare.js";
import {
  APPROVAL_SCHEMA,
  ApprovalRejectedError,
  DEFAULT_APPROVAL_KEY_PATH,
  DEFAULT_TTL_SECONDS,
  assertHumanIdentity,
  hashTask,
  normalizeScope,
  type ApprovalRecord,
  type HumanApprovalRequest,
} from "./approvals.js";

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

async function loadOrCreateTestKey(keyPath?: string): Promise<Buffer> {
  const path = resolve(keyPath ?? DEFAULT_APPROVAL_KEY_PATH);
  try {
    const info = await lstat(path);
    if (!info.isFile()) {
      throw new ApprovalRejectedError("storage", "Approval integrity key is not a regular file.");
    }
    if ((info.mode & 0o077) !== 0) {
      throw new ApprovalRejectedError("storage", "Approval integrity key permissions are too open.");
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
  }
  const secret = randomBytes(32).toString("hex");
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await chmod(dirname(path), 0o700);
  await writeFile(path, `${secret}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
  await chmod(path, 0o600);
  return Buffer.from(secret, "hex");
}

export async function createTestApproval(request: HumanApprovalRequest): Promise<ApprovalRecord> {
  assertHumanIdentity(request);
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

  const createdAtDate = request.now ?? new Date();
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
  const key = await loadOrCreateTestKey(request.keyPath);
  const record: ApprovalRecord = {
    ...withoutMac,
    mac: createHmac("sha256", key).update(canonicalJson(withoutMac), "utf8").digest("hex"),
  };

  const dir = resolve(request.storeDir ?? "");
  if (!request.storeDir) {
    throw new ApprovalRejectedError("storage", "Test approval creation requires an explicit store directory.");
  }
  const path = resolve(dir, `${record.id}.json`);
  try {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await writeFile(path, `${JSON.stringify(record, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error instanceof ApprovalRejectedError) {
      throw error;
    }
    throw new ApprovalRejectedError("storage", "Approval record could not be stored.");
  }
  return record;
}
