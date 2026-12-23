import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  link,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import assert from "node:assert/strict";
import { test } from "node:test";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import {
  ApprovalRejectedError,
  DEFAULT_APPROVAL_STORE,
  HUMAN_CONFIRMATION,
  LEGACY_REPO_APPROVAL_STORE,
  consumeApproval,
  createHumanApproval,
  verifyApproval,
  type ApprovalRejectionCode,
  type HumanApprovalRequest,
} from "./approvals.js";
import { createTestApproval } from "./approvals.test-support.js";
import { writeApprovalEvidence } from "./evidence.js";

installNetworkGuard();

const TASK = "Apply the approved NightWatch reliability patch in the isolated worktree.";
const WORKTREE_ID = "wt_nightwatch_stage2";
const SCOPE = ["tirion.apply"];

const REPO_ROOT = resolve(".");
const TSX_CLI = join(REPO_ROOT, "node_modules", "tsx", "dist", "cli.mjs");
const TSCONFIG = join(REPO_ROOT, "tsconfig.json");
const APPROVE_CLI = join(REPO_ROOT, "approve-cli.ts");
const APPROVALS_MODULE = join(REPO_ROOT, "approvals.ts");
const REPO_ENV_FILE = join(REPO_ROOT, ".env");
const REAL_LATEST_APPROVAL_EVIDENCE = join(REPO_ROOT, "runs", "latest-tirion-approval.jsonl");
const TEMP_ENV_PREFIX = "nightwatch-approvals-";
const TEMP_EVIDENCE_PREFIX = "nightwatch-approval-evidence-";

interface TestEnv {
  readonly root: string;
  readonly storeDir: string;
  readonly keyPath: string;
}

async function tempEnv(): Promise<TestEnv> {
  const root = await mkdtemp(join(tmpdir(), TEMP_ENV_PREFIX));
  return {
    root,
    storeDir: join(root, "approvals"),
    keyPath: join(root, "approval-hmac.key"),
  };
}

/** Removes only a directory this suite created with the given mkdtemp prefix. */
async function removeOwnedTempDir(path: string, prefix: string): Promise<void> {
  if (!path.startsWith(join(tmpdir(), prefix))) {
    throw new Error(`refusing to remove a directory this suite did not create: ${path}`);
  }
  await rm(path, { recursive: true, force: true });
}

async function withTempEnv(fn: (env: TestEnv) => Promise<void>): Promise<void> {
  const env = await tempEnv();
  try {
    await fn(env);
  } finally {
    await removeOwnedTempDir(env.root, TEMP_ENV_PREFIX);
  }
}

function humanRequest(env: TestEnv, overrides: Partial<HumanApprovalRequest> = {}): HumanApprovalRequest {
  return {
    actor: "keerthana",
    createdBy: "human",
    humanConfirmation: HUMAN_CONFIRMATION,
    task: TASK,
    worktreeId: WORKTREE_ID,
    scope: SCOPE,
    ttlSeconds: 3600,
    storeDir: env.storeDir,
    keyPath: env.keyPath,
    ...overrides,
  };
}

function lookup(env: TestEnv, approvalId: string, overrides: Record<string, unknown> = {}) {
  return {
    approvalId,
    task: TASK,
    worktreeId: WORKTREE_ID,
    scope: SCOPE,
    storeDir: env.storeDir,
    keyPath: env.keyPath,
    ...overrides,
  };
}

async function expectRejection(
  run: () => Promise<unknown>,
  code: ApprovalRejectionCode,
): Promise<ApprovalRejectedError> {
  try {
    await run();
  } catch (error) {
    assert.ok(error instanceof ApprovalRejectedError, `expected ApprovalRejectedError, got ${String(error)}`);
    assert.equal(error.code, code);
    return error;
  }
  assert.fail(`expected rejection ${code}`);
}

function runTsx(
  args: readonly string[],
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<{
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [TSX_CLI, "--tsconfig", TSCONFIG, ...args], {
      cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

/**
 * Runs the real approval CLI from `cwd`. Its evidence lands in `cwd/runs`, and a `.env` link keeps
 * loadLocalEnv reading the repository's configuration file.
 */
async function runCli(args: readonly string[], cwd: string, env: NodeJS.ProcessEnv = process.env) {
  if (existsSync(REPO_ENV_FILE)) {
    await symlink(REPO_ENV_FILE, join(cwd, ".env"));
  }
  return runTsx([APPROVE_CLI, ...args], cwd, env);
}

async function sha256OrMissing(path: string): Promise<string> {
  try {
    return createHash("sha256").update(await readFile(path)).digest("hex");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return "missing";
    }
    throw error;
  }
}

test("valid human approval verifies and can be consumed once", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const verified = await verifyApproval(lookup(env, created.id));
  assert.equal(verified.consumed, false);
  assert.equal(verified.record.task, TASK);
  assert.equal(verified.record.worktreeId, WORKTREE_ID);
  assert.deepEqual(verified.record.scope, SCOPE);
  assert.equal(verified.record.createdBy, "human");
  assert.equal(verified.record.oneTimeUse, true);
  assert.equal(typeof verified.record.mac, "string");

  const consumed = await consumeApproval(lookup(env, created.id));
  assert.equal(consumed.consumed, true);
}));

test("missing approval is rejected", () => withTempEnv(async (env) => {
  await createTestApproval(humanRequest(env));
  await expectRejection(
    () => verifyApproval(lookup(env, "approval_00000000-0000-4000-8000-000000000000")),
    "missing",
  );
}));

test("expired approval is rejected", () => withTempEnv(async (env) => {
  const createdAt = new Date("2026-12-17T09:00:00.000Z");
  const created = await createTestApproval(humanRequest(env, { now: createdAt, ttlSeconds: 60 }));
  await expectRejection(
    () => verifyApproval(lookup(env, created.id, { now: new Date("2026-12-17T09:01:00.000Z") })),
    "expired",
  );
}));

test("altered approval mac is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const path = join(env.storeDir, `${created.id}.json`);
  const record = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
  record.mac = "0".repeat(64);
  await writeFile(path, `${JSON.stringify(record, null, 2)}\n`, "utf8");
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "altered");
}));

test("altered task with a recomputed unkeyed digest is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const path = join(env.storeDir, `${created.id}.json`);
  const record = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
  record.task = "A different task than the human approved.";
  record.taskHash = createHash("sha256").update(String(record.task), "utf8").digest("hex");
  record.mac = createHash("sha256").update(JSON.stringify(record), "utf8").digest("hex");
  await writeFile(path, `${JSON.stringify(record, null, 2)}\n`, "utf8");
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "altered");
}));

test("reused approval is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await consumeApproval(lookup(env, created.id));
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "reused");
  await expectRejection(() => consumeApproval(lookup(env, created.id)), "reused");
}));

test("mismatched task is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await expectRejection(
    () => verifyApproval(lookup(env, created.id, { task: "A different exact task" })),
    "mismatched",
  );
}));

test("mismatched worktree identifier is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await expectRejection(
    () => verifyApproval(lookup(env, created.id, { worktreeId: "wt_other" })),
    "mismatched",
  );
}));

test("mismatched scope is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await expectRejection(
    () => verifyApproval(lookup(env, created.id, { scope: ["tirion.apply", "github.push"] })),
    "mismatched",
  );
}));

test("malformed JSON approval is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await writeFile(join(env.storeDir, `${created.id}.json`), "{not-json", "utf8");
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "malformed");
}));

test("malformed approval missing required fields is rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await writeFile(
    join(env.storeDir, `${created.id}.json`),
    `${JSON.stringify({ schema: "nightwatch-tirion-approval/v2", id: created.id })}\n`,
    "utf8",
  );
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "malformed");
}));

test("storage errors fail closed", () => withTempEnv(async (env) => {
  const occupied = join(env.root, "not-a-directory");
  await writeFile(occupied, "occupied", "utf8");
  await expectRejection(() => createTestApproval(humanRequest(env, { storeDir: occupied })), "storage");

  const created = await createTestApproval(humanRequest(env));
  const path = join(env.storeDir, `${created.id}.json`);
  await chmod(path, 0);
  try {
    await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
  } finally {
    await chmod(path, 0o600);
  }
}));

test("Omega cannot self-approve", () => withTempEnv(async (env) => {
  await expectRejection(() => createHumanApproval(humanRequest(env, { actor: "omega" })), "self_approve");
  await expectRejection(() => createHumanApproval(humanRequest(env, { createdBy: "omega" })), "not_human");
}));

test("Tirion cannot self-approve", () => withTempEnv(async (env) => {
  await expectRejection(() => createHumanApproval(humanRequest(env, { actor: "tirion" })), "self_approve");
  await expectRejection(() => createHumanApproval(humanRequest(env, { createdBy: "tirion" })), "not_human");
}));

test("non-human source cannot create approval", () => withTempEnv(async (env) => {
  const previous = process.env.NIGHTWATCH_APPROVAL_SOURCE;
  process.env.NIGHTWATCH_APPROVAL_SOURCE = "tirion";
  try {
    await expectRejection(() => createHumanApproval(humanRequest(env)), "self_approve");
  } finally {
    if (previous === undefined) {
      delete process.env.NIGHTWATCH_APPROVAL_SOURCE;
    } else {
      process.env.NIGHTWATCH_APPROVAL_SOURCE = previous;
    }
  }
}));

test("missing human confirmation is rejected", () => withTempEnv(async (env) => {
  await expectRejection(
    () => createHumanApproval(humanRequest(env, { humanConfirmation: "" })),
    "not_human",
  );
}));

test("approval and rejection evidence is timestamped and secret-safe", () => withTempEnv(async (env) => {
  const evidenceDir = await mkdtemp(join(tmpdir(), TEMP_EVIDENCE_PREFIX));
  try {
    const created = await createTestApproval(humanRequest(env));
    const createdPath = await writeApprovalEvidence({
      event: "approval.created",
      approvalId: created.id,
      actor: created.actor,
      createdBy: created.createdBy,
      task: created.task,
      worktreeId: created.worktreeId,
      scope: created.scope,
      expiresAt: created.expiresAt,
      consumed: false,
      evidenceDir,
    });
    const createdLine = JSON.parse((await readFile(createdPath, "utf8")).trim()) as Record<string, unknown>;
    assert.equal(typeof createdLine.ts, "string");
    assert.equal(createdLine.event, "approval.created");
    assert.equal(createdLine.approvalId, created.id);
    assert.equal(createdLine.applyAuthorized, false);

    const rejectedPath = await writeApprovalEvidence({
      event: "approval.rejected",
      approvalId: created.id,
      code: "mismatched",
      reason: "Approval task does not match the requested task.",
      evidenceDir,
    });
    const rejectedLine = JSON.parse((await readFile(rejectedPath, "utf8")).trim()) as Record<string, unknown>;
    assert.equal(typeof rejectedLine.ts, "string");
    assert.equal(rejectedLine.event, "approval.rejected");
    assert.equal(rejectedLine.code, "mismatched");

    const previous = process.env.SONAR_TOKEN;
    process.env.SONAR_TOKEN = "super-secret-token-value";
    try {
      const secretPath = await writeApprovalEvidence({
        event: "approval.rejected",
        reason: "token leaked super-secret-token-value",
        evidenceDir,
      });
      const secretText = await readFile(secretPath, "utf8");
      assert.equal(secretText.includes("super-secret-token-value"), false);
      assert.match(secretText, /\[redacted\]/);
    } finally {
      if (previous === undefined) {
        delete process.env.SONAR_TOKEN;
      } else {
        process.env.SONAR_TOKEN = previous;
      }
    }
  } finally {
    await removeOwnedTempDir(evidenceDir, TEMP_EVIDENCE_PREFIX);
  }
}));

test("approval store directory is created without creating a git worktree", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const raw = await readFile(join(env.storeDir, `${created.id}.json`), "utf8");
  assert.match(raw, /"worktreeId": "wt_nightwatch_stage2"/);
}));

test("non-interactive create cannot spoof human identity", () => withTempEnv(async (env) => {
  const previous = process.env.NIGHTWATCH_APPROVAL_SOURCE;
  process.env.NIGHTWATCH_APPROVAL_SOURCE = "human";
  try {
    await expectRejection(
      () =>
        createHumanApproval(
          humanRequest(env, {
            createdBy: "human",
            humanConfirmation: HUMAN_CONFIRMATION,
          }),
        ),
      "not_human",
    );
  } finally {
    if (previous === undefined) {
      delete process.env.NIGHTWATCH_APPROVAL_SOURCE;
    } else {
      process.env.NIGHTWATCH_APPROVAL_SOURCE = previous;
    }
  }
}));

test("CLI create rejects non-TTY spoofing of human confirmation", () => withTempEnv(async (env) => {
  const realLatestBefore = await sha256OrMissing(REAL_LATEST_APPROVAL_EVIDENCE);
  const result = await runCli(
    [
      "create",
      "--actor",
      "keerthana",
      "--task",
      TASK,
      "--worktree-id",
      WORKTREE_ID,
      "--scope",
      "tirion.apply",
      "--confirm",
      HUMAN_CONFIRMATION,
    ],
    env.root,
    { ...process.env, NIGHTWATCH_APPROVAL_SOURCE: "human" },
  );
  assert.equal(result.code, 1);
  assert.match(result.stderr, /interactive human terminal/);

  const evidenceLine = /^Rejection evidence: (.+)$/m.exec(result.stderr);
  assert.ok(evidenceLine?.[1], `the CLI must report its rejection evidence path: ${result.stderr}`);
  const evidencePath = await realpath(resolve(env.root, evidenceLine[1]));
  assert.ok(
    evidencePath.startsWith(join(await realpath(env.root), "runs") + "/"),
    `rejection evidence must stay in the test workspace: ${evidencePath}`,
  );
  const evidence = JSON.parse((await readFile(evidencePath, "utf8")).trim()) as Record<string, unknown>;
  assert.equal(evidence.event, "approval.rejected");
  assert.equal(evidence.code, "not_human");
  assert.equal(evidence.applyAuthorized, false);
  assert.equal(await sha256OrMissing(REAL_LATEST_APPROVAL_EVIDENCE), realLatestBefore);
}));

test("concurrent consume allows exactly one success", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const results = await Promise.allSettled([
    consumeApproval(lookup(env, created.id)),
    consumeApproval(lookup(env, created.id)),
  ]);
  const succeeded = results.filter((result) => result.status === "fulfilled");
  const failed = results.filter((result) => result.status === "rejected");
  assert.equal(succeeded.length, 1);
  assert.equal(failed.length, 1);
  const rejection = failed[0];
  assert.ok(rejection && rejection.status === "rejected");
  assert.ok(rejection.reason instanceof ApprovalRejectedError);
  assert.equal(rejection.reason.code, "reused");
}));

test("crash after exclusive consume marker cannot be reused", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await mkdir(env.storeDir, { recursive: true });
  await writeFile(join(env.storeDir, `${created.id}.consumed`), "", "utf8");
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "reused");
  await expectRejection(() => consumeApproval(lookup(env, created.id)), "reused");
}));

test("consume re-checks task, worktree, and scope", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await expectRejection(
    () => consumeApproval(lookup(env, created.id, { task: "different task" })),
    "mismatched",
  );
  await expectRejection(
    () => consumeApproval(lookup(env, created.id, { worktreeId: "wt_other" })),
    "mismatched",
  );
  await expectRejection(
    () => consumeApproval(lookup(env, created.id, { scope: ["github.push"] })),
    "mismatched",
  );
  const stillValid = await verifyApproval(lookup(env, created.id));
  assert.equal(stillValid.consumed, false);
}));

test("path traversal approval ids are rejected before file access", () => withTempEnv(async (env) => {
  await createTestApproval(humanRequest(env));
  await expectRejection(
    () => verifyApproval(lookup(env, "approval_../../../../etc/passwd")),
    "malformed",
  );
  await expectRejection(
    () => verifyApproval(lookup(env, "../approval_00000000-0000-4000-8000-000000000000")),
    "malformed",
  );
}));

test("symlinked approval records are rejected", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const recordFile = join(env.storeDir, `${created.id}.json`);
  const outside = join(env.root, "outside.json");
  await writeFile(outside, await readFile(recordFile, "utf8"), "utf8");
  await writeFile(recordFile, "", "utf8");
  await unlink(recordFile);
  await symlink(outside, recordFile);
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
}));

test("open integrity key permissions fail closed", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  await chmod(env.keyPath, 0o644);
  await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
}));

test("hardlinked approval records are rejected by the trusted verifier", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const recordFile = join(env.storeDir, `${created.id}.json`);
  const alias = join(env.root, "hardlinked-record.json");
  await link(recordFile, alias);
  try {
    await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
    await expectRejection(() => consumeApproval(lookup(env, created.id)), "storage");
  } finally {
    await unlink(alias);
  }
  const verified = await verifyApproval(lookup(env, created.id));
  assert.equal(verified.consumed, false);
}));

test("hardlinked integrity keys and consume markers fail closed", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const keyAlias = join(env.root, "hardlinked-key");
  await link(env.keyPath, keyAlias);
  try {
    await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
  } finally {
    await unlink(keyAlias);
  }

  await consumeApproval(lookup(env, created.id));
  const marker = join(env.storeDir, `${created.id}.consumed`);
  const markerAlias = join(env.root, "hardlinked-marker.consumed");
  await link(marker, markerAlias);
  try {
    await expectRejection(() => verifyApproval(lookup(env, created.id)), "storage");
    await expectRejection(() => consumeApproval(lookup(env, created.id)), "storage");
  } finally {
    await unlink(markerAlias);
  }
}));

const LEGACY_PROBE = `import { pathToFileURL } from "node:url";
const input = JSON.parse(process.argv[2]);
const { verifyApproval, consumeApproval, LEGACY_REPO_APPROVAL_STORE } = await import(pathToFileURL(input.module).href);
const results = [];
for (const [op, run] of [["verify", verifyApproval], ["consume", consumeApproval]]) {
  try {
    await run({ ...input.lookup, storeDir: LEGACY_REPO_APPROVAL_STORE });
    results.push({ op, outcome: "accepted" });
  } catch (error) {
    results.push({ op, outcome: "rejected", code: error?.code ?? null, message: String(error?.message ?? error) });
  }
}
console.log(JSON.stringify({ cwd: process.cwd(), results }));
`;

test("legacy repository-local approval records are not accepted after migration", () => withTempEnv(async (env) => {
  const created = await createTestApproval(humanRequest(env));
  const recordBytes = await readFile(join(env.storeDir, `${created.id}.json`));
  const legacyMessage = /Repository-local approval records are not accepted after migration/;

  // The repository's own legacy path is refused from the path alone, before any file access under runs/.
  const repoVerify = await expectRejection(
    () => verifyApproval(lookup(env, created.id, { storeDir: LEGACY_REPO_APPROVAL_STORE })),
    "storage",
  );
  assert.match(repoVerify.message, legacyMessage);
  const repoConsume = await expectRejection(
    () => consumeApproval(lookup(env, created.id, { storeDir: LEGACY_REPO_APPROVAL_STORE })),
    "storage",
  );
  assert.match(repoConsume.message, legacyMessage);

  // A valid record that really exists in a legacy store is still refused, and left untouched.
  const workspace = join(env.root, "workspace");
  const legacyDir = join(workspace, LEGACY_REPO_APPROVAL_STORE);
  await mkdir(legacyDir, { recursive: true });
  const legacyRecord = join(legacyDir, `${created.id}.json`);
  await writeFile(legacyRecord, recordBytes);
  const probeScript = join(env.root, "legacy-probe.mjs");
  await writeFile(probeScript, LEGACY_PROBE, "utf8");
  const probe = await runTsx(
    [probeScript, JSON.stringify({ module: APPROVALS_MODULE, lookup: lookup(env, created.id) })],
    workspace,
  );
  assert.equal(probe.code, 0, `legacy probe failed: ${probe.stderr}`);
  const report = JSON.parse(probe.stdout.trim()) as {
    cwd: string;
    results: { op: string; outcome: string; code?: string; message?: string }[];
  };
  assert.equal(await realpath(report.cwd), await realpath(workspace));
  assert.deepEqual(
    report.results.map(({ op, outcome, code }) => ({ op, outcome, code })),
    [
      { op: "verify", outcome: "rejected", code: "storage" },
      { op: "consume", outcome: "rejected", code: "storage" },
    ],
  );
  for (const result of report.results) {
    assert.match(result.message ?? "", legacyMessage);
  }
  assert.deepEqual(await readFile(legacyRecord), recordBytes);
  assert.deepEqual(await readdir(legacyDir), [`${created.id}.json`]);

  await expectRejection(
    () => verifyApproval({ ...lookup(env, created.id), storeDir: undefined }),
    "missing",
  );
}));

test("default approval store is outside the repository", async () => {
  const repo = resolve(".");
  const store = resolve(DEFAULT_APPROVAL_STORE);
  assert.equal(store.startsWith(`${repo}/`), false);
  assert.match(store, /[/\\]\.config[/\\]nightwatch-sre[/\\]approvals$/);
});
