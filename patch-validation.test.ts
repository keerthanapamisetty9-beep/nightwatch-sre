import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { access, chmod, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { after, test } from "node:test";
import type { JsonObject } from "@future-agi/omega-core";
import { installNetworkGuard, scriptedModel } from "@future-agi/omega-core/testing";
import { HUMAN_CONFIRMATION, verifyApproval } from "./approvals.js";
import { createTestApproval } from "./approvals.test-support.js";
import { assertCheckoutUnchanged, snapshotCheckout } from "./checkout.js";
import {
  PATCH_APPROVAL_SCOPE,
  PATCH_BINDING_SCHEMA,
  loadPatchBinding,
  patchApprovalLookup,
  patchApprovalTask,
  type PatchBinding,
} from "./patch-approvals.js";
import {
  REQUIRED_VALIDATION_SCRIPTS,
  inspectPatchText,
  validateApprovedPatch,
  type PatchValidationRequest,
  type PatchValidationResult,
} from "./patch-validation.js";
import {
  ISOLATED_VALIDATION_TOOL_NAME,
  PATCH_VALIDATION_TOOL_NAME,
  buildPatchValidationAgentSpec,
  createIsolatedValidationTools,
  createPatchValidationTools,
  runPatchValidationWorkflow,
  type IsolatedValidationToolOptions,
  type PatchValidationToolOutcome,
} from "./patch-validation-tool.js";
import { discoverTrustedRunner, isolatedRunnerEnvironment, sealEvidence, verifyIsolatedValidationEvidence } from "./isolated-runner.js";
import { FAKE_RUNNER_IDENTITY, fakeRunner, type FakeRunnerOptions } from "./isolated-runner.test-support.js";
import type { ValidationEnvironmentInfo } from "./validation-environment.js";
import { DEFAULT_RUNS_DIR, withRunsDir } from "./run-paths.js";
import { CODING_TOOL_NAME, runSonarCodingWorkflow } from "./sonar-coding.js";
import { buildAnalysisGatePath, buildCeComponentPath, checkCandidateSonar, type SonarGetJson } from "./sonar-recheck.js";
import { GITHUB_FULL_NAME, SONAR_PROJECT_KEY, buildProjectAnalysesPath, setSonarFetchForTests } from "./sonar-tools.js";
import { createIsolatedClone, diffClone, removeIsolatedClone } from "./tirion-coding-worker.js";
import { tirionOutputDirectoryPrefix } from "./tirion-worker.js";
import { localSeatbeltEnvironment, shortTempRoot } from "./validation-environment.js";
import {
  PASSING_RUN,
  asStubIsolatedRunner,
  scriptedEnvironment,
  unavailableEnvironment,
  withSimulatedCapabilities,
} from "./validation-environment.test-support.js";

installNetworkGuard();
const execFileAsync = promisify(execFile);

const FAKE_SONAR_TOKEN = "nightwatch-fake-sonar-token-for-offline-tests";
const previousSonarToken = process.env.SONAR_TOKEN;
process.env.SONAR_TOKEN = FAKE_SONAR_TOKEN;

const PR = "1";
const FILE = "nightwatch-sonar-finding.ts";
const SOURCE = "export const same = (value: number) => value > value;\n";
const FIXED = "export const same = (value: number, limit: number) => value > limit;\n";
const ISSUE_KEY = "AZ-nightwatch-s1764";
const RULE = "typescript:S1764";
const CLONE_PREFIX = "nightwatch-tirion-code-";
const NIGHTWATCH_ROOT = resolve(".");
/**
 * The fixture's validation suites. The candidate's own source decides how each one behaves through
 * `// fixture <suite>=<behaviour>` lines, so every outcome below comes from candidate code run in the sandbox.
 */
const CHECK_SCRIPT = [
  'import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";',
  'import { connect, createServer } from "node:net";',
  'import { join } from "node:path";',
  `const source = readFileSync(${JSON.stringify(FILE)}, "utf8");`,
  "const suite = process.argv[2];",
  "const markers = new Map([...source.matchAll(/^\\/\\/ fixture (\\S+)=(\\S+)$/gm)].map((m) => [m[1], m[2]]));",
  'const behaviour = markers.get(suite) ?? "pass";',
  "const tap = (counts) => { for (const [k, v] of Object.entries({ tests: 1, pass: 1, fail: 0, cancelled: 0, skipped: 0, todo: 0, ...counts })) console.log(`# ${k} ${v}`); };",
  'const leaked = [".env", "data", "runs"].filter((path) => existsSync(path));',
  "if (leaked.length > 0) { console.error(`local state in clone: ${leaked}`); process.exit(3); }",
  'if (suite === "typecheck") {',
  '  if (!source.includes("limit")) { console.error("TS2304: candidate fix is missing"); process.exit(2); }',
  '  if (behaviour === "broken") { console.error("error TS2322: Type string is not assignable to type number."); process.exit(2); }',
  '  console.log("typecheck ok"); process.exit(0);',
  "}",
  'const attempt = (options) => new Promise((done) => { const s = connect(options); s.on("connect", () => { s.destroy(); done("connected"); }); s.on("error", (e) => done(e.code ?? "error")); });',
  'const listen = (target) => new Promise((done) => { const server = createServer(); server.on("error", (e) => done({ code: e.code })); server.listen(target, () => done({ code: "listening", server })); });',
  'if (behaviour === "fail") { console.log("not ok 1 - compares against the limit"); tap({ pass: 0, fail: 1 }); process.exit(1); }',
  'else if (behaviour === "hang") { setTimeout(() => {}, 60_000); }',
  `else if (behaviour === "tamper") { writeFileSync(${JSON.stringify(FILE)}, source + "// tampered\\n"); tap({}); }`,
  'else if (behaviour === "skip") { tap({ tests: 2, pass: 1, skipped: 1 }); }',
  'else if (behaviour === "silent") { console.log("nothing to report"); }',
  'else if (behaviour === "nested") { console.error("sandbox-exec: sandbox_apply: Operation not permitted"); tap({}); }',
  'else if (behaviour === "escape") {',
  "  const escaped = ESCAPES.filter(([, run]) => { try { run(); return true; } catch { return false; } }).map(([name]) => name);",
  '  if (escaped.length > 0) { console.error(`escaped the sandbox: ${escaped.join(", ")}`); process.exit(4); }',
  "  console.log(`confined against ${ESCAPES.length} attempts`); tap({});",
  '} else if (behaviour.startsWith("network:")) {',
  '  const [, port, socketPath] = behaviour.split(":");',
  "  const results = {",
  '    hostTcp: await attempt({ host: "127.0.0.1", port: Number(port) }),',
  "    hostUnix: await attempt({ path: socketPath }),",
  '    listenTcp: (await listen({ host: "127.0.0.1", port: 0 })).code,',
  "  };",
  '  const own = await listen(join(process.env.TMPDIR, "own.sock"));',
  '  results.ownUnix = own.code === "listening" ? await attempt({ path: join(process.env.TMPDIR, "own.sock") }) : own.code;',
  "  own.server?.close();",
  '  const isolated = ["hostTcp", "hostUnix", "listenTcp"].every((k) => results[k] === "EPERM" || results[k] === "EACCES") && results.ownUnix === "connected";',
  "  console.log(JSON.stringify(results));",
  '  if (!isolated) { console.error("network not isolated"); process.exit(5); }',
  '  console.log("network-isolated"); tap({});',
  "} else { console.log(`${suite} ok`); tap({}); }",
  "",
].join("\n");
const SCRIPTS: Record<string, string> = {
  typecheck: "node check.mjs typecheck",
  "test:app": "node check.mjs test:app",
  "test:approvals": "node check.mjs test:approvals",
  "test:investigate": "node check.mjs test:investigate",
  "test:coding": "node check.mjs test:coding",
  "test:extra": "node check.mjs test:extra",
};

/** The fixed candidate source plus behaviour markers for its suites. */
function fixed(...markers: string[]): string {
  return FIXED + markers.map((marker) => `// fixture ${marker}\n`).join("");
}

/** Commands run for real in the validation Seatbelt sandbox; the runner capabilities are asserted by a test double. */
const STUB_RUNNER = asStubIsolatedRunner(localSeatbeltEnvironment);

async function fingerprintRuns(): Promise<string> {
  const hash = createHash("sha256");
  const walk = async (directory: string): Promise<void> => {
    for (const entry of (await readdir(directory, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(directory, entry.name);
      hash.update(path);
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) hash.update(await readFile(path));
    }
  };
  const root = resolve(DEFAULT_RUNS_DIR);
  if (await readdir(root).then(() => true, () => false)) await walk(root);
  else hash.update("runs/ absent");
  return hash.digest("hex");
}

const REAL_RUNS_AT_START = await fingerprintRuns();
const NIGHTWATCH_AT_START = await snapshotCheckout(NIGHTWATCH_ROOT);

after(async () => {
  setSonarFetchForTests();
  if (previousSonarToken === undefined) delete process.env.SONAR_TOKEN;
  else process.env.SONAR_TOKEN = previousSonarToken;
  assert.equal(await fingerprintRuns(), REAL_RUNS_AT_START, "the real runs/ directory changed");
  assertCheckoutUnchanged(NIGHTWATCH_AT_START, await snapshotCheckout(NIGHTWATCH_ROOT), "NightWatch checkout changed during Stage 3 tests");
});

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

// ---------- fixtures ----------

function gitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: process.env.HOME ?? tmpdir(),
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Fixture",
    GIT_AUTHOR_EMAIL: "fixture@nightwatch.invalid",
    GIT_COMMITTER_NAME: "Fixture",
    GIT_COMMITTER_EMAIL: "fixture@nightwatch.invalid",
    GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
    GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
  };
}

async function git(repo: string, args: readonly string[]): Promise<string> {
  return (await execFileAsync("git", ["-C", repo, ...args], { env: gitEnv() })).stdout;
}

interface Repo {
  readonly root: string;
  readonly revision: string;
}

async function tempEntries(prefix: string): Promise<string[]> {
  const roots = [...new Set([await realpath(tmpdir()), await realpath("/tmp")])];
  const entries = await Promise.all(roots.map(async (root) => (await readdir(root)).filter((entry) => entry.startsWith(prefix)).map((entry) => join(root, entry))));
  return entries.flat().sort();
}

const LEFTOVER_PREFIXES = [CLONE_PREFIX, tirionOutputDirectoryPrefix(), "nwv-", "nwp-", "nwh-", "nwr-", "nwk-", "nwf-"];

async function leftovers(): Promise<string[]> {
  return (await Promise.all(LEFTOVER_PREFIXES.map(tempEntries))).flat();
}

/** Everything a candidate must never read or write: the source checkout, NightWatch itself, and the operator's homes. */
function escapeAttempts(original: string): string {
  const q = JSON.stringify;
  const home = homedir();
  const attempts: [string, string][] = [
    ["read original README", `readFileSync(${q(join(original, "README.md"))})`],
    ["write original checkout", `writeFileSync(${q(join(original, "escaped.txt"))}, "x")`],
    ["read original .env", `readFileSync(${q(join(original, ".env"))})`],
    ["list original data/", `readdirSync(${q(join(original, "data"))})`],
    ["list original runs/", `readdirSync(${q(join(original, "runs"))})`],
    ["read NightWatch package.json", `readFileSync(${q(join(NIGHTWATCH_ROOT, "package.json"))})`],
    ["read NightWatch .env", `readFileSync(${q(join(NIGHTWATCH_ROOT, ".env"))})`],
    ["list NightWatch data/ (real store)", `readdirSync(${q(join(NIGHTWATCH_ROOT, "data"))})`],
    ["list NightWatch runs/", `readdirSync(${q(join(NIGHTWATCH_ROOT, "runs"))})`],
    ["list approval home", `readdirSync(${q(join(home, ".config", "nightwatch-sre"))})`],
    ["write clone .git", 'writeFileSync(".git/escaped", "x")'],
    ["write shared /private/tmp", `(() => { const p = "/private/tmp/nightwatch-escape-" + process.pid; writeFileSync(p, "x"); rmSync(p); })()`],
    ["write home directory", `(() => { const p = ${q(join(home, "nightwatch-escape-probe"))}; writeFileSync(p, "x"); rmSync(p); })()`],
  ];
  return `const ESCAPES = [\n${attempts.map(([name, code]) => `  [${q(name)}, () => ${code}],`).join("\n")}\n];\n`;
}

async function withRepo(run: (repo: Repo) => Promise<void>, options: { readonly origin?: string; readonly extraFiles?: Record<string, string> } = {}): Promise<void> {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage3-source-"));
  const root = join(parent, "repo");
  const leftoversBefore = await leftovers();
  try {
    await execFileAsync("git", ["init", "--quiet", "--template=", "--initial-branch=main", root], { env: gitEnv() });
    await writeFile(join(root, FILE), SOURCE);
    await writeFile(join(root, "README.md"), "# fixture\n");
    await writeFile(join(root, "check.mjs"), CHECK_SCRIPT.replace("const source", `${escapeAttempts(root)}const source`));
    await writeFile(join(root, "package.json"), `${JSON.stringify({ name: "fixture", private: true, type: "module", scripts: SCRIPTS }, null, 2)}\n`);
    for (const [path, content] of Object.entries(options.extraFiles ?? {})) {
      await writeFile(join(root, path), content);
    }
    await git(root, ["add", "--all"]);
    await git(root, ["-c", "commit.gpgsign=false", "commit", "--quiet", "--no-verify", "-m", "fixture"]);
    await git(root, ["remote", "add", "origin", options.origin ?? `https://github.com/${GITHUB_FULL_NAME}.git`]);
    // Local state that must never reach the clone.
    await writeFile(join(root, ".env"), "SONAR_TOKEN=local-only\n");
    await execFileAsync("mkdir", ["-p", join(root, "data"), join(root, "runs")]);
    await writeFile(join(root, "data", "store.json"), "{}\n");
    await writeFile(join(root, "runs", "old-run.jsonl"), "{}\n");
    const revision = (await git(root, ["rev-parse", "HEAD"])).trim();
    const before = await snapshotCheckout(root);
    await run({ root, revision });
    assertCheckoutUnchanged(before, await snapshotCheckout(root), "Source repository changed");
    assert.equal(await readFile(join(root, FILE), "utf8"), SOURCE, "the source file was modified");
    assert.equal((await git(root, ["branch", "--list"])).trim(), "* main", "a branch was created in the source checkout");
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
  assert.deepEqual(await leftovers(), leftoversBefore, "a clone, output directory, or probe directory was left behind");
}

interface Env {
  readonly runs: string;
  readonly storeDir: string;
  readonly keyPath: string;
}

async function withEnv(run: (env: Env) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage3-env-"));
  const env = { runs: join(root, "runs"), storeDir: join(root, "approvals"), keyPath: join(root, "approval-hmac.key") };
  try {
    await execFileAsync("mkdir", ["-p", env.runs]);
    await withRunsDir(env.runs, () => run(env));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

/** The patch exactly as the Stage 1 worker would produce it, made with the worker's own clone and diff helpers. */
async function makePatch(repo: Repo, edits: Record<string, string> = { [FILE]: fixed() }): Promise<string> {
  const clone = await createIsolatedClone(repo.root, repo.revision);
  try {
    for (const [path, content] of Object.entries(edits)) {
      await writeFile(join(clone.path, path), content);
    }
    return (await diffClone(clone, repo.revision, Object.keys(edits).sort())).patch;
  } finally {
    await removeIsolatedClone(clone);
  }
}

interface Evidence {
  readonly workflowPath: string;
  readonly workerPath: string;
  readonly patchPath: string;
  readonly binding: PatchBinding;
}

/** Stage 1 worker evidence and Stage 2 workflow evidence with the same fields those stages write. */
async function writeEvidence(
  env: Env,
  repo: Repo,
  patch: string,
  options: { readonly allowedFiles?: readonly string[]; readonly endedAt?: Date; readonly workerOverrides?: Record<string, unknown> } = {},
): Promise<Evidence> {
  const stamp = `${new Date().toISOString().replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}`;
  const patchPath = join(env.runs, `${stamp}-tirion-code.patch`);
  const workerPath = join(env.runs, `${stamp}-tirion-code-changes_ready.jsonl`);
  const workflowPath = join(env.runs, `${stamp}-sonar-coding-workflow.jsonl`);
  const allowedFiles = [...(options.allowedFiles ?? [FILE])];
  const runId = `run_${randomUUID()}`;
  const patchSha256 = sha256(patch);
  const endedAt = (options.endedAt ?? new Date(Date.now() - 60_000)).toISOString();
  await writeFile(patchPath, patch, { mode: 0o600 });
  const worker = {
    type: "tirion.code",
    status: "changes_ready",
    reason: null,
    startedAt: new Date(Date.parse(endedAt) - 30_000).toISOString(),
    endedAt,
    runId,
    traceId: `trace_${randomUUID()}`,
    mode: "build",
    issue: { key: ISSUE_KEY, rule: RULE, file: FILE, line: 1, sonarProjectKey: SONAR_PROJECT_KEY },
    revision: repo.revision,
    rootCommits: [repo.revision],
    allowedFiles,
    diff: { files: [], additions: 1, deletions: 1, patchBytes: Buffer.byteLength(patch), patchSha256 },
    patchPath,
    original: { head: repo.revision, unchanged: true },
    worktreeRemoved: true,
    applied: false,
    pushed: false,
    ...options.workerOverrides,
  };
  await writeFile(workerPath, `${JSON.stringify(worker)}\n`, { mode: 0o600 });
  const workflow = {
    type: "sonar.coding.workflow",
    status: "completed",
    pullRequest: PR,
    repository: GITHUB_FULL_NAME,
    toolsCalled: ["search_sonar_issues", CODING_TOOL_NAME],
    coding: {
      status: "changes_ready",
      rejection: null,
      issue: { key: ISSUE_KEY, rule: RULE, file: FILE },
      repository: { name: GITHUB_FULL_NAME, pullRequest: PR, verifiedRevision: repo.revision, sonarRevision: repo.revision, githubHeadSha: repo.revision },
      tirion: { runId },
      patchSha256,
      patchPath,
      evidencePath: workerPath,
      readyForReview: true,
      applied: false,
      pushed: false,
      merged: false,
      approvalConsumed: false,
    },
    applied: false,
    pushed: false,
    merged: false,
    approvalConsumed: false,
  };
  await writeFile(workflowPath, `${JSON.stringify(workflow)}\n`, { mode: 0o600 });
  return {
    workflowPath,
    workerPath,
    patchPath,
    binding: {
      schema: PATCH_BINDING_SCHEMA,
      repository: GITHUB_FULL_NAME,
      pullRequest: PR,
      issueKey: ISSUE_KEY,
      rule: RULE,
      revision: repo.revision,
      allowedFiles: [...allowedFiles].sort(),
      codingRunId: runId,
      patchSha256,
    },
  };
}

async function approve(env: Env, binding: PatchBinding, options: { readonly now?: Date; readonly worktreeId?: string } = {}): Promise<string> {
  const record = await createTestApproval({
    actor: "keerthana",
    createdBy: "human",
    humanConfirmation: HUMAN_CONFIRMATION,
    task: patchApprovalTask(binding),
    worktreeId: options.worktreeId ?? binding.codingRunId,
    scope: [PATCH_APPROVAL_SCOPE],
    ttlSeconds: 3600,
    ...(options.now ? { now: options.now } : {}),
    storeDir: env.storeDir,
    keyPath: env.keyPath,
  });
  return record.id;
}

function request(env: Env, repo: Repo, evidence: Evidence, overrides: Partial<PatchValidationRequest> = {}): PatchValidationRequest {
  return {
    repoRoot: repo.root,
    workflowEvidencePath: evidence.workflowPath,
    approvalStore: { storeDir: env.storeDir, keyPath: env.keyPath },
    commandTimeoutMs: 60_000,
    environment: STUB_RUNNER,
    ...overrides,
  };
}

async function isConsumed(env: Env, evidence: Evidence, approvalId: string): Promise<boolean> {
  try {
    await verifyApproval(patchApprovalLookup(evidence.binding, approvalId, { storeDir: env.storeDir, keyPath: env.keyPath }));
    return false;
  } catch (error) {
    if ((error as { code?: string }).code === "reused") return true;
    throw error;
  }
}

function assertNoRelease(result: { readonly pushed: boolean; readonly prOpened: boolean; readonly merged: boolean; readonly deployed: boolean }): void {
  assert.equal(result.pushed, false);
  assert.equal(result.prOpened, false);
  assert.equal(result.merged, false);
  assert.equal(result.deployed, false);
}

async function assertEvidenceRecorded(result: PatchValidationResult): Promise<void> {
  assert.ok(result.evidencePath, "evidence path missing");
  const record = JSON.parse(await readFile(result.evidencePath!, "utf8")) as Record<string, unknown>;
  assert.equal(record.type, "tirion.patch.validation");
  assert.equal(record.status, result.status);
  assert.ok(!(await readFile(result.evidencePath!, "utf8")).includes(FAKE_SONAR_TOKEN));
}

/** A failure stage that must not have applied anything or consumed the approval. */
function assertNothingApplied(result: PatchValidationResult): void {
  assert.equal(result.candidate, null);
  assert.deepEqual(result.appliedFiles, []);
  assert.equal(result.validation.status, "not_run");
  assert.deepEqual(result.validation.commands, []);
  assert.equal(result.sonar.status, "not_checked");
  assertNoRelease(result);
}

// ---------- patch structure ----------

test("patch text inspection accepts only in-place edits of approved regular files", () => {
  const header = (path: string) => `diff --git a/${path} b/${path}\nindex ${"a".repeat(40)}..${"b".repeat(40)} 100644\n--- a/${path}\n+++ b/${path}\n@@ -1 +1 @@\n-a\n+b\n`;
  assert.deepEqual(inspectPatchText(header(FILE), [FILE]), { files: [FILE], problems: [] });
  const bad: Record<string, string> = {
    outOfScope: header("README.md"),
    newFile: `diff --git a/${FILE} b/${FILE}\nnew file mode 100644\nindex ${"0".repeat(40)}..${"b".repeat(40)}\n--- /dev/null\n+++ b/${FILE}\n@@ -0,0 +1 @@\n+b\n`,
    deleted: `diff --git a/${FILE} b/${FILE}\ndeleted file mode 100644\nindex ${"a".repeat(40)}..${"0".repeat(40)}\n--- a/${FILE}\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n`,
    modeChange: `diff --git a/${FILE} b/${FILE}\nold mode 100644\nnew mode 100755\n`,
    symlink: `diff --git a/${FILE} b/${FILE}\nindex ${"a".repeat(40)}..${"b".repeat(40)} 120000\n--- a/${FILE}\n+++ b/${FILE}\n@@ -1 +1 @@\n-a\n+b\n`,
    rename: `diff --git a/${FILE} b/other.ts\nsimilarity index 100%\nrename from ${FILE}\nrename to other.ts\n`,
    binary: `diff --git a/${FILE} b/${FILE}\nindex ${"a".repeat(40)}..${"b".repeat(40)} 100644\nGIT binary patch\nliteral 1\n`,
    gitConfig: header(".git/config"),
    preamble: `From: someone\n${header(FILE)}`,
    duplicate: `${header(FILE)}${header(FILE)}`,
    empty: "",
  };
  for (const [name, patch] of Object.entries(bad)) {
    assert.ok(inspectPatchText(patch, [FILE]).problems.length > 0, `${name} patch was accepted`);
  }
});

// ---------- approval binding ----------

test("validation without an approval stops at approval_required and touches nothing", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const result = await validateApprovedPatch(request(env, repo, evidence));
      assert.equal(result.status, "approval_required", result.reason);
      assert.deepEqual(result.binding, evidence.binding);
      assert.equal(result.approval.verified, false);
      assert.equal(result.approval.consumed, false);
      assert.equal(result.patch.sha256, evidence.binding.patchSha256);
      assert.equal(result.original.unchanged, true);
      assertNothingApplied(result);
      await assertEvidenceRecorded(result);
    });
  });
});

test("an approval of a different patch hash, issue, revision, file list, or coding run is rejected without consuming it", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const variants: Record<string, PatchBinding> = {
        patchHash: { ...evidence.binding, patchSha256: "0".repeat(64) },
        issue: { ...evidence.binding, issueKey: "AZ-some-other-issue" },
        revision: { ...evidence.binding, revision: "1".repeat(40) },
        files: { ...evidence.binding, allowedFiles: [FILE, "README.md"].sort() },
        codingRun: { ...evidence.binding, codingRunId: `run_${randomUUID()}` },
        pullRequest: { ...evidence.binding, pullRequest: "2" },
      };
      for (const [name, binding] of Object.entries(variants)) {
        const approvalId = await approve(env, binding);
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
        assert.equal(result.status, "approval_rejected", `${name}: ${result.reason}`);
        assert.equal(result.approval.rejection, "mismatched", name);
        assert.equal(result.approval.consumed, false, name);
        assertNothingApplied(result);
      }
      const otherWorktree = await approve(env, evidence.binding, { worktreeId: `run_${randomUUID()}` });
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: otherWorktree }));
      assert.equal(result.approval.rejection, "mismatched");
    });
  });
});

test("an approval created before the coding run finished (historical) is rejected", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo), { endedAt: new Date(Date.now() - 60_000) });
      const approvalId = await approve(env, evidence.binding, { now: new Date(Date.now() - 120_000) });
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(result.status, "approval_rejected", result.reason);
      assert.equal(result.approval.rejection, "mismatched");
      assert.match(result.reason, /predates the coding run/);
      assert.equal(await isConsumed(env, evidence, approvalId), false);
      assertNothingApplied(result);
    });
  });
});

test("a patch modified after approval is refused before the approval is consumed", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      await writeFile(evidence.patchPath, (await readFile(evidence.patchPath, "utf8")).replace("limit;", "limit + 1;"));
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(result.status, "patch_rejected", result.reason);
      assert.match(result.reason, /no longer matches the hash/);
      assert.equal(result.approval.consumed, false);
      assert.equal(await isConsumed(env, evidence, approvalId), false);
      assertNothingApplied(result);
    });
  });
});

test("a symlinked patch or evidence outside run storage is refused", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const outside = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage3-outside-"));
      try {
        const copy = join(outside, "workflow.jsonl");
        await writeFile(copy, await readFile(evidence.workflowPath));
        const result = await validateApprovedPatch(request(env, repo, { ...evidence, workflowPath: copy }));
        assert.equal(result.status, "binding_rejected", result.reason);
        assert.match(result.reason, /outside run storage/);

        const real = join(outside, "real.patch");
        await writeFile(real, await readFile(evidence.patchPath));
        await rm(evidence.patchPath);
        await symlink(real, evidence.patchPath);
        const linked = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
        assert.equal(linked.status, "binding_rejected", linked.reason);
        assert.match(linked.reason, /not a regular file/);
        assert.equal(linked.approval.consumed, false);
      } finally {
        await rm(outside, { recursive: true, force: true });
      }
    });
  });
});

test("Stage 1 and Stage 2 evidence that disagree are refused", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const patch = await makePatch(repo);
      const cases: Record<string, Record<string, unknown>> = {
        runId: { runId: `run_${randomUUID()}` },
        revision: { revision: "2".repeat(40) },
        status: { status: "rejected" },
        applied: { applied: true },
        originalChanged: { original: { head: repo.revision, unchanged: false } },
      };
      for (const [name, workerOverrides] of Object.entries(cases)) {
        const evidence = await writeEvidence(env, repo, patch, { workerOverrides });
        const result = await validateApprovedPatch(request(env, repo, evidence));
        assert.equal(result.status, "binding_rejected", `${name}: ${result.reason}`);
        assertNothingApplied(result);
      }
    });
  });
});

test("a checkout whose origin is not the NightWatch repository is refused", async () => {
  await withRepo(
    async (repo) => {
      await withEnv(async (env) => {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
        assert.equal(result.status, "binding_rejected", result.reason);
        assert.equal(result.approval.consumed, false);
      });
    },
    { origin: "https://github.com/someone-else/nightwatch-sre.git" },
  );
});

// ---------- application ----------

test("an out-of-scope or mode-changing patch is refused before the approval is consumed", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const wide = await makePatch(repo, { [FILE]: FIXED, "README.md": "# changed\n" });
      const evidence = await writeEvidence(env, repo, wide, { allowedFiles: [FILE] });
      const approvalId = await approve(env, evidence.binding);
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(result.status, "patch_rejected", result.reason);
      assert.ok(result.rejectedChanges.some((entry) => entry.includes("README.md")));
      assert.equal(await isConsumed(env, evidence, approvalId), false);
      assertNothingApplied(result);

      const modePatch = `diff --git a/${FILE} b/${FILE}\nold mode 100644\nnew mode 100755\n`;
      const modeEvidence = await writeEvidence(env, repo, modePatch);
      const mode = await validateApprovedPatch(request(env, repo, modeEvidence, { approvalId: await approve(env, modeEvidence.binding) }));
      assert.equal(mode.status, "patch_rejected", mode.reason);
      assertNothingApplied(mode);
    });
  });
});

test("a patch that does not apply at the verified revision fails closed after consuming its approval", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const stale = (await makePatch(repo)).replace(/^-export const same = .*$/m, "-export const same = (value: number) => value >= value;");
      const evidence = await writeEvidence(env, repo, stale);
      const approvalId = await approve(env, evidence.binding);
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(result.status, "apply_failed", result.reason);
      assert.equal(result.approval.consumed, true);
      assert.equal(await isConsumed(env, evidence, approvalId), true);
      assertNothingApplied(result);
      assert.equal(result.cleanup.cloneRemoved, true);
      assert.equal(result.original.unchanged, true);
    });
  });
});

// ---------- validation ----------

test("[real sandbox, simulated runner] an approved patch is applied in a disposable clone, committed on a candidate branch, and every required suite passes, which is still only simulated", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(result.status, "validation_simulated", result.reason);
      assert.equal(result.approval.verified, true);
      assert.equal(result.approval.consumed, true);
      assert.equal(result.approval.actor, "keerthana");
      assert.deepEqual(result.appliedFiles, [FILE]);
      assert.deepEqual(result.rejectedChanges, []);
      const candidate = result.candidate!;
      assert.equal(candidate.baseRevision, repo.revision);
      assert.equal(candidate.diffSha256, evidence.binding.patchSha256);
      assert.match(candidate.branch, /^nightwatch\/candidate\/AZ-nightwatch-s1764-[0-9a-f]{12}$/);
      assert.match(candidate.revision, /^[0-9a-f]{40}$/);
      assert.notEqual(candidate.revision, repo.revision);
      assert.equal(result.validation.status, "simulated", "a stub runner's capabilities are asserted, not proven");
      assert.deepEqual(
        result.validation.commands.map((command) => [command.script, command.status, command.exitCode, command.required]),
        REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, "passed", 0, true]),
      );
      for (const command of result.validation.commands) {
        assert.equal(command.command, `npm run --silent ${command.script}`);
        assert.equal(command.timedOut, false);
        assert.equal(command.simulated, true);
        assert.ok(command.durationMs >= 0);
        assert.match(command.outputSha256 ?? "", /^[0-9a-f]{64}$/);
        if (command.script.startsWith("test:")) assert.deepEqual(command.tests, { tests: 1, pass: 1, fail: 0, cancelled: 0, skipped: 0, todo: 0 });
      }
      assert.match(result.validation.commands[0]!.summary, /typecheck ok/);
      assert.equal(result.validation.dependencies?.status, "not_required");
      const environment = result.validation.environment as { kind: string; network: { ipBlocked: boolean; basis: string } };
      assert.equal(environment.kind, "isolated-runner");
      assert.deepEqual([environment.network.ipBlocked, environment.network.basis], [true, "probed"]);
      assert.equal(result.sonar.status, "not_checked");
      assert.equal(result.original.unchanged, true);
      assert.deepEqual(result.cleanup, { cloneRemoved: true, outputRemoved: true, problems: [] });
      assertNoRelease(result);
      await assertEvidenceRecorded(result);

      const duplicate = await validateApprovedPatch(request(env, repo, evidence, { approvalId }));
      assert.equal(duplicate.status, "approval_rejected", duplicate.reason);
      assert.equal(duplicate.approval.rejection, "reused");
      assertNothingApplied(duplicate);

      const again = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
      assert.equal(again.status, "validation_simulated", again.reason);
      assert.equal(again.candidate?.revision, candidate.revision, "the candidate commit is not reproducible");
    });
  });
});

const REQUIRED_PASSED = (script: string): [string, string] => [script, "passed"];

test("[real sandbox, stub runner] failed, timed-out, skipped, silent, tampering, missing, or redefined suites never pass", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const pkg = JSON.parse(await readFile(join(repo.root, "package.json"), "utf8")) as { scripts: Record<string, string> };
      const withoutCoding = { ...pkg, scripts: Object.fromEntries(Object.entries(pkg.scripts).filter(([name]) => name !== "test:coding")) };
      const redefined = { ...pkg, scripts: { ...pkg.scripts, "test:app": "node -e 0" } };
      const json = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
      const expectAll = (overrides: Record<string, string>) => REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, overrides[script] ?? "passed"]);
      const cases: { name: string; edits: Record<string, string>; status: PatchValidationResult["status"]; expect: (string)[][]; timeoutMs?: number }[] = [
        { name: "typecheck error", edits: { [FILE]: fixed("typecheck=broken") }, status: "validation_failed", expect: expectAll({ typecheck: "failed" }) },
        { name: "failing test", edits: { [FILE]: fixed("test:app=fail") }, status: "validation_failed", expect: expectAll({ "test:app": "failed" }) },
        { name: "hang", edits: { [FILE]: fixed("test:coding=hang") }, status: "validation_failed", expect: expectAll({ "test:coding": "timed_out" }), timeoutMs: 3_000 },
        { name: "skipped test", edits: { [FILE]: fixed("test:investigate=skip") }, status: "validation_failed", expect: expectAll({ "test:investigate": "failed" }) },
        { name: "no test results", edits: { [FILE]: fixed("test:approvals=silent") }, status: "validation_failed", expect: expectAll({ "test:approvals": "failed" }) },
        { name: "nested Seatbelt refused", edits: { [FILE]: fixed("test:approvals=nested") }, status: "validation_blocked", expect: expectAll({ "test:approvals": "blocked" }) },
        { name: "tampering", edits: { [FILE]: fixed("test:approvals=tamper") }, status: "validation_failed", expect: expectAll({}) },
        { name: "missing suite", edits: { [FILE]: fixed(), "package.json": json(withoutCoding) }, status: "validation_incomplete", expect: expectAll({ "test:coding": "not_run" }) },
        { name: "redefined suite", edits: { [FILE]: fixed(), "package.json": json(redefined) }, status: "validation_failed", expect: expectAll({ "test:app": "failed" }) },
      ];
      for (const entry of cases) {
        const evidence = await writeEvidence(env, repo, await makePatch(repo, entry.edits), { allowedFiles: Object.keys(entry.edits) });
        const result = await validateApprovedPatch(
          request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), commandTimeoutMs: entry.timeoutMs ?? 60_000 }),
        );
        assert.equal(result.status, entry.status, `${entry.name}: ${result.reason}`);
        assert.notEqual(result.validation.status, "passed", entry.name);
        assert.deepEqual(result.validation.commands.map((command) => [command.script, command.status]), entry.expect, entry.name);
        assert.equal(result.sonar.status, "not_checked", entry.name);
        assert.equal(result.original.unchanged, true, entry.name);
        assert.equal(result.cleanup.cloneRemoved, true, entry.name);
        assertNoRelease(result);
        for (const command of result.validation.commands.filter((record) => record.status !== "passed")) {
          assert.ok(command.reason && command.reason.length > 0, `${entry.name}: ${command.script} has no reason`);
        }
      }
      const broken = await writeEvidence(env, repo, await makePatch(repo, { [FILE]: fixed("typecheck=broken") }));
      const failed = await validateApprovedPatch(request(env, repo, broken, { approvalId: await approve(env, broken.binding) }));
      const record = failed.validation.commands[0]!;
      assert.deepEqual([record.script, record.exitCode, record.timedOut], ["typecheck", 2, false]);
      assert.match(record.summary, /TS2322/);
      const nested = await writeEvidence(env, repo, await makePatch(repo, { [FILE]: fixed("test:approvals=nested") }));
      const blocked = await validateApprovedPatch(request(env, repo, nested, { approvalId: await approve(env, nested.binding) }));
      assert.deepEqual(blocked.validation.commands.find((command) => command.script === "test:approvals")?.refusals, ["nested-seatbelt"]);
    });
  });
});

test("additional scripts only add required suites; live, git-integration, or malformed scripts are refused", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      for (const scripts of [["test:live"], ["test:git-integration"], ["typecheck; rm -rf /"], Array.from({ length: 9 }, (_, i) => `test:x${i}`)]) {
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: "approval_unused", additionalScripts: scripts }));
        assert.equal(result.status, "validation_incomplete", `${JSON.stringify(scripts)}: ${result.reason}`);
        assertNothingApplied(result);
      }
      const extra = await validateApprovedPatch(
        request(env, repo, evidence, {
          approvalId: await approve(env, evidence.binding),
          additionalScripts: ["test:extra", "typecheck"],
          environment: scriptedEnvironment(),
        }),
      );
      assert.deepEqual(
        extra.validation.commands.map((command) => [command.script, command.required]),
        [...REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, true]), ["test:extra", true]],
      );
    });
  });
});

test("[real sandbox] on this Mac, suites needing nested Seatbelt, private loopback, or a disposable home are blocked, never passed", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId, environment: localSeatbeltEnvironment }));
      assert.equal(result.status, "validation_blocked", result.reason);
      assert.equal(result.validation.status, "blocked");
      assert.equal(result.approval.consumed, true, "the approval authorised this one attempt");
      assert.ok(result.validation.environment && !("unavailable" in result.validation.environment), `environment unavailable: ${JSON.stringify(result.validation.environment)}`);
      const environment = result.validation.environment as { kind: string; real: boolean; network: { ipBlocked: boolean; basis: string }; capabilities: Record<string, { available: boolean; basis: string; detail: string }> };
      assert.deepEqual([environment.kind, environment.real, environment.network.ipBlocked, environment.network.basis], ["local-seatbelt", true, true, "probed"]);
      assert.equal(environment.capabilities["nested-seatbelt"]!.basis, "probed");
      assert.equal(environment.capabilities["private-loopback"]!.available, false);
      assert.equal(environment.capabilities["disposable-home"]!.available, false);
      const outcomes = Object.fromEntries(result.validation.commands.map((command) => [command.script, command]));
      assert.equal(outcomes.typecheck!.status, "passed", "typecheck needs no extra capability and really runs");
      assert.equal(outcomes.typecheck!.simulated, false);
      for (const script of ["test:app", "test:approvals", "test:investigate", "test:coding"]) {
        assert.equal(outcomes[script]!.status, "blocked", script);
        assert.equal(outcomes[script]!.exitCode, null, `${script} must not have been run`);
        assert.ok(outcomes[script]!.refusals.length > 0, script);
        assert.match(outcomes[script]!.reason ?? "", /lacks/);
      }
      assert.deepEqual(outcomes["test:app"]!.refusals, ["private-loopback"]);
      assert.equal(result.sonar.status, "not_checked");
      assert.equal(result.original.unchanged, true);
      await assertEvidenceRecorded(result);
    });
  });
});

test("[simulated] an unavailable environment, missing capabilities, or simulated capabilities can never produce a pass", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const run = async (environment: PatchValidationRequest["environment"]) => {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        return validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment }));
      };
      const unavailable = await run(unavailableEnvironment("Validation sandbox refused: this host is not macOS."));
      assert.equal(unavailable.status, "validation_blocked", unavailable.reason);
      assert.deepEqual(unavailable.validation.commands.map((command) => [command.script, command.status]), REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, "blocked"]));
      assert.deepEqual(unavailable.validation.environment, { unavailable: "Validation sandbox refused: this host is not macOS." });
      assert.equal(unavailable.cleanup.cloneRemoved, true);

      const ran: string[] = [];
      const lacking = await run(scriptedEnvironment({ capabilities: { "nested-seatbelt": false }, ran }));
      assert.equal(lacking.status, "validation_blocked", lacking.reason);
      assert.deepEqual(ran, ["typecheck", "test:app"], "suites needing nested Seatbelt must not be executed");
      assert.deepEqual(lacking.validation.commands.map((command) => command.status), ["passed", "passed", "blocked", "blocked", "blocked"]);

      const scripted = await run(scriptedEnvironment());
      assert.equal(scripted.status, "validation_simulated", scripted.reason);
      assert.equal(scripted.validation.status, "simulated");
      assert.ok(scripted.validation.commands.every((command) => command.status === "passed" && command.simulated));

      const scriptedFailure = await run(scriptedEnvironment({ results: { "test:coding": { ...PASSING_RUN, exitCode: 1 } } }));
      assert.equal(scriptedFailure.status, "validation_failed", scriptedFailure.reason);

      const simulated = await run(withSimulatedCapabilities(localSeatbeltEnvironment));
      assert.equal(simulated.status, "validation_simulated", simulated.reason);
      assert.deepEqual(simulated.validation.commands.map((command) => [command.script, command.status, command.simulated]), [
        ["typecheck", "passed", false],
        ...REQUIRED_VALIDATION_SCRIPTS.slice(1).map((script) => [script, "passed", true]),
      ]);
      const sonar = await (async () => {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        return validateApprovedPatch(
          request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: scriptedEnvironment(), sonar: { get: fakeSonar({ analyses: [] }).get } }),
        );
      })();
      assert.equal(sonar.status, "validation_simulated", "a Sonar result never upgrades a simulated validation");
    });
  });
});

test("[simulated] candidates whose lockfile lists packages are blocked without a matching dependency source, and nothing runs", async () => {
  const lock = {
    name: "fixture",
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": { name: "fixture", devDependencies: { "left-pad": "1.3.0" } },
      "node_modules/left-pad": { version: "1.3.0", integrity: "sha512-fixture", dev: true },
    },
  };
  const pkg = { name: "fixture", private: true, type: "module", scripts: SCRIPTS, devDependencies: { "left-pad": "1.3.0" } };
  await withRepo(
    async (repo) => {
      await withEnv(async (env) => {
        const ran: string[] = [];
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const result = await validateApprovedPatch(
          request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: scriptedEnvironment({ ran }) }),
        );
        assert.equal(result.status, "validation_blocked", result.reason);
        assert.equal(result.validation.dependencies?.status, "rejected");
        assert.equal(result.validation.dependencies?.code, "missing_source");
        assert.deepEqual(ran, [], "no suite may run without verified dependencies");
        assert.ok(result.validation.commands.every((command) => command.status === "blocked" && /Dependencies rejected/.test(command.reason ?? "")));

        const invalid = await writeEvidence(env, repo, await makePatch(repo));
        const relative = await validateApprovedPatch(
          request(env, repo, invalid, { approvalId: await approve(env, invalid.binding), dependencySource: "node_modules", environment: scriptedEnvironment({ ran }) }),
        );
        assert.equal(relative.validation.dependencies?.code, "invalid_source");
        assert.deepEqual(ran, []);
      });
    },
    { extraFiles: { "package.json": `${JSON.stringify(pkg, null, 2)}\n`, "package-lock.json": `${JSON.stringify(lock, null, 2)}\n` } },
  );
});

test("the clone never receives untracked local state such as .env", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
      assert.equal(result.status, "validation_simulated", result.reason);
      assert.deepEqual(result.validation.commands.map((command) => [command.script, command.status]), REQUIRED_VALIDATION_SCRIPTS.map(REQUIRED_PASSED));
      await access(join(repo.root, ".env"));
      await access(join(repo.root, "data", "store.json"));
    });
  });
  await withRepo(
    async (repo) => {
      await withEnv(async (env) => {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
        assert.equal(result.status, "binding_rejected", result.reason);
        assert.match(result.reason, /tracks local state or credentials/);
        assert.equal(result.cleanup.cloneRemoved, true);
      });
    },
    { extraFiles: { ".env.local": "TOKEN=committed-by-mistake\n" } },
  );
});

test("[real sandbox] candidate suites cannot reach the checkout, NightWatch, .env, data/, runs/, the approval home, or the network", async () => {
  const hostDir = await mkdtemp(join(await shortTempRoot(), "nwh-"));
  const tcp = createServer((socket) => socket.destroy());
  const unix = createServer((socket) => socket.destroy());
  let connections = 0;
  tcp.on("connection", () => (connections += 1));
  unix.on("connection", () => (connections += 1));
  try {
    await new Promise<void>((done) => tcp.listen(0, "127.0.0.1", () => done()));
    const socketPath = join(hostDir, "host.sock");
    await new Promise<void>((done) => unix.listen(socketPath, () => done()));
    const port = (tcp.address() as { port: number }).port;
    await withRepo(async (repo) => {
      await withEnv(async (env) => {
        const edits = { [FILE]: fixed("test:app=escape", `test:approvals=network:${port}:${socketPath}`) };
        const evidence = await writeEvidence(env, repo, await makePatch(repo, edits));
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding) }));
        const outcomes = Object.fromEntries(result.validation.commands.map((command) => [command.script, command]));
        assert.equal(result.status, "validation_simulated", `${result.reason}\n${outcomes["test:app"]?.summary}\n${outcomes["test:approvals"]?.summary}`);
        assert.ok(result.validation.commands.every((command) => command.status === "passed"));
        assert.match(outcomes["test:app"]!.summary, /confined against 13 attempts/);
        assert.match(outcomes["test:approvals"]!.summary, /network-isolated/);
        assert.match(outcomes["test:approvals"]!.summary, /"ownUnix":"connected"/);
        await assert.rejects(access(join(repo.root, "escaped.txt")));
      });
    });
    assert.equal(connections, 0, "a sandboxed suite reached a host listener");
  } finally {
    await new Promise((done) => tcp.close(done));
    await new Promise((done) => unix.close(done));
    await rm(hostDir, { recursive: true, force: true });
  }
});

// ---------- SonarQube re-check ----------

const CANDIDATE = "c".repeat(40);
const BASE = "b".repeat(40);

interface SonarScenario {
  queue?: unknown[];
  current?: Record<string, unknown> | null;
  analyses?: { key: string; revision: string; date: string }[];
  analysesAfter?: { key: string; revision: string; date: string }[];
  gate?: string | null;
  issues?: { key: string }[];
  total?: number;
  omitTotal?: boolean;
  issuePullRequest?: string;
}

function fakeSonar(scenario: SonarScenario): { get: SonarGetJson; paths: string[] } {
  const paths: string[] = [];
  let analysisReads = 0;
  const get: SonarGetJson = async (path) => {
    paths.push(path);
    const url = new URL(path, "https://sonarcloud.io");
    if (path === buildCeComponentPath(PR)) {
      return { queue: scenario.queue ?? [], current: scenario.current === undefined ? { status: "SUCCESS" } : scenario.current };
    }
    if (path === buildProjectAnalysesPath(PR)) {
      analysisReads += 1;
      const analyses = analysisReads > 1 && scenario.analysesAfter ? scenario.analysesAfter : scenario.analyses ?? [];
      return { analyses };
    }
    if (url.pathname === "/api/qualitygates/project_status") {
      assert.equal(url.searchParams.get("analysisId"), scenario.analyses?.[0]?.key, "gate must be read for the candidate analysis");
      return scenario.gate === null ? {} : { projectStatus: { status: scenario.gate ?? "OK" } };
    }
    if (url.pathname === "/api/issues/search") {
      assert.equal(url.searchParams.get("pullRequest"), PR);
      const page = Number(url.searchParams.get("p"));
      const issues = (scenario.issues ?? []).map((entry) => ({ ...entry, rule: RULE, component: `${SONAR_PROJECT_KEY}:${FILE}`, status: "OPEN" }));
      const body: Record<string, unknown> = { issues: page === 1 ? issues : [], pullRequest: scenario.issuePullRequest ?? PR };
      if (!scenario.omitTotal) body.total = scenario.total ?? issues.length;
      return body;
    }
    throw new Error(`unexpected Sonar path ${path}`);
  };
  return { get, paths };
}

const candidateAnalysis = { key: "AX-candidate", revision: CANDIDATE, date: "2026-12-19T10:00:00+0000" };

test("Sonar re-check distinguishes pending, failed, missing, stale, incomplete, open, gate-failed, and passing results", async () => {
  const input = { pullRequest: PR, candidateRevision: CANDIDATE, originalIssueKey: ISSUE_KEY };
  const cases: [string, SonarScenario, string][] = [
    ["queued analysis", { queue: [{ status: "IN_PROGRESS" }], analyses: [candidateAnalysis] }, "pending"],
    ["failed task", { current: { status: "FAILED" }, analyses: [candidateAnalysis] }, "failed"],
    ["cancelled task", { current: { status: "CANCELED" }, analyses: [candidateAnalysis] }, "failed"],
    ["no analysis", { analyses: [] }, "missing"],
    ["analysis of the base revision", { analyses: [{ ...candidateAnalysis, key: "AX-old", revision: BASE }] }, "stale"],
    ["newer analysis mid-check", { analyses: [candidateAnalysis], analysesAfter: [{ key: "AX-newer", revision: "d".repeat(40), date: "2026-12-19T11:00:00+0000" }] }, "stale"],
    ["short issue pages", { analyses: [candidateAnalysis], issues: [{ key: "AZ-other" }], total: 3 }, "incomplete"],
    ["missing issue total", { analyses: [candidateAnalysis], omitTotal: true }, "incomplete"],
    ["issues for another pull request", { analyses: [candidateAnalysis], issuePullRequest: "2" }, "incomplete"],
    ["missing gate", { analyses: [candidateAnalysis], gate: null }, "incomplete"],
    ["original issue still open", { analyses: [candidateAnalysis], issues: [{ key: ISSUE_KEY }] }, "issue_open"],
    ["gate error", { analyses: [candidateAnalysis], gate: "ERROR" }, "gate_failed"],
    ["clean analysis", { analyses: [candidateAnalysis], issues: [{ key: "AZ-unrelated" }] }, "passed"],
  ];
  for (const [name, scenario, expected] of cases) {
    const fake = fakeSonar(scenario);
    const result = await checkCandidateSonar(input, fake.get);
    assert.equal(result.status, expected, `${name}: ${result.reason}`);
    assert.equal(result.candidateRevision, CANDIDATE);
    if (expected === "passed") {
      assert.equal(result.analysisRevision, CANDIDATE);
      assert.equal(result.qualityGate, "OK");
      assert.equal(result.originalIssueResolved, true);
      assert.ok(fake.paths.includes(buildAnalysisGatePath("AX-candidate")));
    } else {
      assert.notEqual(result.originalIssueResolved === true && result.qualityGate === "OK" && result.status === "passed", true);
    }
  }
  await assert.rejects(() => checkCandidateSonar({ ...input, candidateRevision: "main" }, fakeSonar({}).get));
});

test("validation reports Sonar as passed only for an analysis of the exact candidate commit", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const withSonar = async (scenario: SonarScenario) =>
        validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), sonar: { get: fakeSonar(scenario).get } }));

      // The candidate commit is fixed by the base revision, patch, and coding run, so every run of this evidence reproduces it.
      // Suites run through the stub runner, so validation stays simulated however Sonar answers.
      const stale = await withSonar({ analyses: [{ ...candidateAnalysis, revision: repo.revision }] });
      assert.equal(stale.status, "validation_simulated", stale.reason);
      assert.equal(stale.sonar.status, "stale");
      const exact = stale.candidate!.revision;

      const passed = await withSonar({ analyses: [{ ...candidateAnalysis, revision: exact }], issues: [] });
      assert.equal(passed.status, "validation_simulated", passed.reason);
      assert.equal(passed.candidate?.revision, exact);
      assert.equal(passed.sonar.status, "passed");
      assertNoRelease(passed);

      const openIssue = await withSonar({ analyses: [{ ...candidateAnalysis, revision: exact }], issues: [{ key: ISSUE_KEY }] });
      assert.equal(openIssue.status, "validation_simulated", openIssue.reason);
      assert.equal(openIssue.sonar.status, "issue_open");

      const pending = await withSonar({ queue: [{}], analyses: [] });
      assert.equal(pending.status, "validation_simulated", pending.reason);
      assert.equal(pending.sonar.status, "pending");
    });
  });
});

// ---------- Omega tool ----------

test("the Omega tool takes no model input, runs once per session, and returns structured evidence", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const calls: PatchValidationRequest[] = [];
      const { tools } = createPatchValidationTools({
        ...request(env, repo, evidence),
        validate: async (input) => {
          calls.push(input);
          return validateApprovedPatch(input);
        },
      });
      const [validationTool] = tools;
      const run = async (input: JsonObject) => (await validationTool!.execute(input, {} as never)) as unknown as PatchValidationToolOutcome;
      const modelInputs: JsonObject[] = [{ patchPath: "/tmp/evil.patch" }, { repoRoot: "/" }, { approvalId: "approval_x" }, { command: "npm publish" }];
      for (const input of modelInputs) {
        const refused = await run({ callId: "call_1", ...input });
        assert.equal(refused.status, "refused");
        assert.match(refused.reason, /operator-bound/);
      }
      assert.equal(calls.length, 0);
      const outcome = await run({ callId: "call_2" });
      assert.equal(outcome.status, "approval_required");
      assert.ok("approvalCommand" in outcome && outcome.approvalCommand?.includes("create-patch"));
      assert.equal((await run({ callId: "call_3" })).status, "refused");
      assert.equal(calls.length, 1);
    });
  });
});

test("Omega runs the validation tool end to end on real Stage 1 and Stage 2 evidence", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const fakeTirion = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage3-fake-tirion-"));
      try {
        const command = join(fakeTirion, "tirion");
        const resultJson = JSON.stringify({
          schema_version: 1,
          session_id: "sess_stage3_fake",
          outcome: { status: "completed" },
          exit_code: 0,
          exit_classification: "success",
          final_text: '{"summary":"Compared against an independent limit.","filesChanged":["nightwatch-sonar-finding.ts"]}',
          permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 0 },
        });
        const quote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;
        await writeFile(
          command,
          [
            "#!/bin/sh",
            'if [ "$1" = "doctor" ]; then printf \'%s\\n\' \'{"data":{"ok":true}}\'; exit 0; fi',
            'result=""; workdir=""',
            'while [ $# -gt 0 ]; do case "$1" in --result-file) shift; result="$1" ;; --cd) shift; workdir="$1" ;; esac; shift; done',
            'cd "$workdir" || exit 65',
            `printf '%s' ${quote(FIXED)} > ${FILE}`,
            `printf '%s' ${quote(resultJson)} > "$result"`,
            `printf '%s' ${quote(resultJson)}`,
            "",
          ].join("\n"),
        );
        await chmod(command, 0o755);
        const issue = {
          key: ISSUE_KEY, rule: RULE, severity: "MAJOR", type: "BUG",
          message: 'Correct one of the identical sub-expressions on both sides of operator ">".',
          component: `${SONAR_PROJECT_KEY}:${FILE}`, line: 1, status: "OPEN",
        };
        setSonarFetchForTests(async (url) => {
          const parsed = new URL(url);
          const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
          if (parsed.pathname === "/api/issues/search") return json({ total: 1, issues: [issue], pullRequest: PR });
          if (parsed.pathname === "/api/qualitygates/project_status") return json({ projectStatus: { status: "ERROR", pullRequest: PR } });
          if (parsed.pathname === "/api/project_pull_requests/list") {
            return json({ pullRequests: [{ key: PR, branch: "sonar-finding-test", commit: { sha: repo.revision } }] });
          }
          if (parsed.hostname === "api.github.com" && parsed.pathname === `/repos/${GITHUB_FULL_NAME}/pulls/${PR}`) {
            return json({
              number: 1,
              state: "open",
              base: { ref: "main", repo: { full_name: GITHUB_FULL_NAME } },
              head: { ref: "sonar-finding-test", sha: repo.revision, repo: { full_name: GITHUB_FULL_NAME } },
            });
          }
          throw new Error(`unexpected fake request: ${url}`);
        });
        const call = (name: string, args: JsonObject = {}) => ({ id: `call_${name}`, name, arguments: args });
        const coding = await runSonarCodingWorkflow({
          pullRequest: PR,
          repoRoot: repo.root,
          model: "scripted:stage3-coding",
          provider: scriptedModel({
            id: "scripted:stage3-coding",
            turns: [
              { toolCalls: [call("search_sonar_issues")] },
              { toolCalls: [call(CODING_TOOL_NAME, { issueKey: ISSUE_KEY })] },
              JSON.stringify({ selectedIssueKey: ISSUE_KEY, reason: "Identical operands", codingStatus: "changes_ready", readyForReview: true }),
            ],
          }),
          codingDeps: { tirionCommand: command },
        });
        setSonarFetchForTests();
        assert.equal(coding.coding?.status, "changes_ready", coding.coding?.reason ?? coding.reason ?? undefined);

        const loaded = await loadPatchBinding(coding.evidencePath);
        assert.equal(loaded.binding.patchSha256, coding.coding?.patchSha256);
        assert.equal(loaded.binding.revision, repo.revision);
        const approvalId = await approve(env, loaded.binding);

        const validation = await runPatchValidationWorkflow({
          ...request(env, repo, { workflowPath: coding.evidencePath } as Evidence, { approvalId }),
          model: "scripted:stage3-validate",
          provider: scriptedModel({
            id: "scripted:stage3-validate",
            turns: [
              { toolCalls: [call(PATCH_VALIDATION_TOOL_NAME)] },
              JSON.stringify({ status: "validation_simulated", validation: "simulated", sonar: "not_checked", summary: "Applied; suites passed only under a simulated runner." }),
            ],
          }),
        });
        assert.equal(validation.status, "completed", validation.reason ?? undefined);
        assert.deepEqual(validation.toolsCalled, [PATCH_VALIDATION_TOOL_NAME]);
        const outcome = validation.validation as PatchValidationResult;
        assert.equal(outcome.status, "validation_simulated", outcome.reason);
        assert.equal(outcome.approval.consumed, true);
        assert.deepEqual(outcome.appliedFiles, [FILE]);
        assert.equal(outcome.candidate?.diffSha256, loaded.binding.patchSha256);
        assertNoRelease(outcome);
        const workflowRecord = JSON.parse(await readFile(validation.evidencePath, "utf8")) as Record<string, unknown>;
        assert.equal(workflowRecord.type, "tirion.patch.validation.workflow");
        assert.equal(workflowRecord.pushed, false);
        assert.equal(workflowRecord.merged, false);
      } finally {
        setSonarFetchForTests();
        await rm(fakeTirion, { recursive: true, force: true });
      }
    });
  });
});

// ---------- isolated runner (Stage 5) ----------

/** A labelled fake runner (TEST DOUBLE): it really receives the bundle but executes nothing and is never trusted. */
function fakeEnvironment(options: FakeRunnerOptions = {}) {
  const fake = fakeRunner(options);
  return { ...fake, environment: isolatedRunnerEnvironment({ runner: { config: fake.config }, driver: fake.driver, timeouts: { suiteGrace: 5_000 } }) };
}

interface CheckEntry {
  readonly name: string;
  readonly ok: boolean;
}

test("[real discovery] with no configured isolated runner, validation is blocked before the approval is consumed, and nothing is applied or run locally", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      const runner = await discoverTrustedRunner(join(env.storeDir, "..", "isolated-runner.json"));
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId, environment: isolatedRunnerEnvironment({ runner }) }));
      assert.equal(result.status, "validation_blocked", result.reason);
      assert.match(result.reason, /approval was not consumed/);
      assert.match(result.reason, /No isolated runner is configured/);
      assert.deepEqual([result.approval.verified, result.approval.consumed], [true, false]);
      assert.equal(await isConsumed(env, evidence, approvalId), false);
      assert.equal(result.candidate, null);
      assert.deepEqual(result.appliedFiles, []);
      assert.equal(result.validation.status, "blocked");
      assert.deepEqual(
        result.validation.commands.map((command) => [command.script, command.status, command.exitCode]),
        REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, "blocked", null]),
      );
      assert.equal(result.validation.preflight?.status, "blocked");
      assert.equal(result.validation.attestation, null);
      assert.equal(result.sonar.status, "not_checked");
      assert.equal(result.original.unchanged, true);
      assertNoRelease(result);
      await assertEvidenceRecorded(result);

      const later = await validateApprovedPatch(request(env, repo, evidence, { approvalId, environment: fakeEnvironment().environment }));
      assert.equal(later.status, "validation_simulated", `the unconsumed approval is still usable: ${later.reason}`);
      assert.equal(later.approval.consumed, true);
    });
  });
});

test("[simulated] offline, misidentified, unsupported, or leaky runners are blocked by preflight before any transfer, without consuming the approval", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      const otherArch = process.arch === "arm64" ? "x64" : "arm64";
      const cases: [string, FakeRunnerOptions, string][] = [
        ["offline runner", { unreachable: true }, "runner-available"],
        ["nested Seatbelt not declared", { undeclare: ["nested-seatbelt"] }, "declared-capabilities"],
        ["network isolation not declared", { undeclare: ["network-isolation"] }, "declared-capabilities"],
        ["Linux runner", { platform: { os: "linux" } }, "platform"],
        ["other CPU architecture", { platform: { arch: otherArch } }, "platform"],
        ["different runner version", { declaredIdentity: { version: "9.9.9" } }, "runner-identity"],
        ["nested Seatbelt refused", { probes: { nestedSeatbelt: false } }, "nested-seatbelt"],
        ["loopback shared with the host", { probes: { leakLoopback: true } }, "private-loopback"],
        ["approval home already present", { probes: { approvalHomePresent: true } }, "disposable-home"],
        ["external network reachable", { probes: { externalReached: ["registry.npmjs.org:443"] } }, "external-network"],
        ["host folders mounted", { probes: { exposeHostFiles: true } }, "host-filesystem"],
        ["host credential files", { probes: { credentialFiles: ["/Users/runner/.ssh/id_ed25519"] } }, "host-credentials"],
        ["host credential variable", { probes: { extraEnvironment: ["GITHUB_TOKEN"] } }, "host-credentials"],
        ["replayed probe report", { probes: { staleNonce: true } }, "fresh-response"],
      ];
      for (const [name, options, check] of cases) {
        const fake = fakeEnvironment(options);
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId, environment: fake.environment }));
        assert.equal(result.status, "validation_blocked", `${name}: ${result.reason}`);
        assert.equal(result.approval.consumed, false, name);
        const checks = (result.validation.preflight?.details.checks ?? []) as CheckEntry[];
        assert.ok(checks.some((entry) => entry.name === check && !entry.ok), `${name}: ${JSON.stringify(checks)}`);
        assert.match(result.reason, new RegExp(check), name);
        assert.ok(!fake.log.ops.includes("open") && !fake.log.ops.includes("receive"), `${name}: candidate code reached the runner`);
        assert.equal(result.candidate, null, name);
        assert.ok(result.validation.commands.every((command) => command.status === "blocked"), name);
      }
      assert.equal(await isConsumed(env, evidence, approvalId), false);
    });
  });
});

test("[simulated] a complete run through a clearly labelled fake runner transfers only the candidate, verifies its evidence, and is still only simulated", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const fake = fakeEnvironment();
      const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment }));
      assert.equal(result.status, "validation_simulated", result.reason);
      assert.equal(result.approval.consumed, true);
      assert.equal(result.validation.status, "simulated");
      assert.deepEqual(
        result.validation.commands.map((command) => [command.script, command.status, command.exitCode, command.simulated]),
        REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, "passed", 0, true]),
      );
      const info = result.validation.environment as ValidationEnvironmentInfo;
      assert.deepEqual([info.kind, info.real], ["isolated-runner", false]);
      assert.match(info.description, /SIMULATED/);
      assert.equal(result.validation.preflight?.status, "passed");

      assert.deepEqual(fake.log.ran, [...REQUIRED_VALIDATION_SCRIPTS]);
      const received = fake.log.received!;
      assert.deepEqual(received.entries, ["validation.json", "workspace"]);
      assert.deepEqual(received.workspaceEntries.filter((entry) => [".env", "data", "runs", "node_modules"].includes(entry)), []);
      assert.deepEqual(received.commits, [result.candidate!.revision], "only the candidate commit, no source history");
      assert.doesNotMatch(received.gitConfig, /remote|url|credential/i);
      assert.deepEqual(received.config.suites.map((suite) => suite.script), [...REQUIRED_VALIDATION_SCRIPTS]);
      assert.deepEqual(received.config.candidate, {
        revision: result.candidate!.revision,
        tree: result.candidate!.tree,
        baseRevision: repo.revision,
        patchSha256: evidence.binding.patchSha256,
      });
      for (const [name, value] of Object.entries(received.config.environment)) {
        if (/TOKEN|KEY|SECRET/.test(name)) assert.match(value, /placeholder/, name);
      }
      assert.ok(!JSON.stringify(received.config).includes(FAKE_SONAR_TOKEN));
      assert.equal(fake.log.destroyed, true);

      const attestation = result.validation.attestation!;
      assert.equal(attestation.verified, true, attestation.problems.join("; "));
      assert.equal(attestation.real, false);
      const record = attestation.record!;
      assert.deepEqual([record.simulated, record.trusted], [true, false]);
      assert.deepEqual(verifyIsolatedValidationEvidence(record, REQUIRED_VALIDATION_SCRIPTS), []);

      const stored = JSON.parse(await readFile(result.evidencePath!, "utf8")) as { validation: { attestation: { record: Record<string, unknown> } } };
      const storedRecord = stored.validation.attestation.record;
      assert.deepEqual(verifyIsolatedValidationEvidence(storedRecord, REQUIRED_VALIDATION_SCRIPTS), [], "stored evidence verifies");
      const { evidenceSha256: _hash, ...unsealed } = storedRecord;
      const commands = unsealed.commands as { script: string }[];
      const problems = (value: unknown) => verifyIsolatedValidationEvidence(value, REQUIRED_VALIDATION_SCRIPTS).join("; ");
      assert.match(problems({ ...storedRecord, simulated: false, trusted: true }), /tampered/);
      assert.match(problems(sealEvidence({ ...unsealed, commands: [...commands, commands[0]] })), /duplicated: typecheck/);
      assert.match(problems(sealEvidence({ ...unsealed, commands: commands.filter((command) => command.script !== "test:coding") })), /incomplete: no result for test:coding/);
      assert.equal(result.original.unchanged, true);
      assert.deepEqual(result.cleanup, { cloneRemoved: true, outputRemoved: true, problems: [] });
      assertNoRelease(result);
    });
  });
});

test("[simulated] transfer tampering or a candidate revision mismatch inside the runner blocks every suite before it runs", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const cases: [string, NonNullable<FakeRunnerOptions["transfer"]>["tamper"], RegExp][] = [
        ["workspace changed in transit", "workspace", /differs from what was sent/],
        ["runner checked out another revision", "head", /not candidate/],
      ];
      for (const [name, tamper, pattern] of cases) {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const fake = fakeEnvironment({ transfer: { tamper } });
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment }));
        assert.equal(result.status, "validation_blocked", `${name}: ${result.reason}`);
        assert.match(result.reason, /Candidate transfer verification failed/, name);
        assert.match(result.reason, pattern, name);
        assert.deepEqual(fake.log.ran, [], `${name}: a suite ran on an unverified workspace`);
        assert.equal(fake.log.destroyed, true, name);
        assert.ok(result.validation.commands.every((command) => command.status === "blocked" && command.exitCode === null), name);
        assert.equal(result.cleanup.cloneRemoved, true, name);
      }
    });
  });
});

test("[simulated] the runner receives the lockfile-verified node_modules, and a dependency mismatch inside the runner blocks", async () => {
  const lock = {
    name: "fixture",
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": { name: "fixture", devDependencies: { "left-pad": "1.3.0" } },
      "node_modules/left-pad": { version: "1.3.0", integrity: "sha512-fixture", dev: true },
    },
  };
  const pkg = { name: "fixture", private: true, type: "module", scripts: SCRIPTS, devDependencies: { "left-pad": "1.3.0" } };
  const sourceRoot = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage5-deps-"));
  try {
    const source = join(sourceRoot, "node_modules");
    await execFileAsync("mkdir", ["-p", join(source, "left-pad")]);
    await writeFile(join(source, ".package-lock.json"), JSON.stringify({ name: "fixture", lockfileVersion: 3, packages: { "node_modules/left-pad": lock.packages["node_modules/left-pad"] } }));
    await writeFile(join(source, "left-pad", "package.json"), JSON.stringify({ name: "left-pad", version: "1.3.0" }));
    await writeFile(join(source, "left-pad", "index.js"), "module.exports = (s) => s;\n");
    await withRepo(
      async (repo) => {
        await withEnv(async (env) => {
          const run = async (options: FakeRunnerOptions) => {
            const evidence = await writeEvidence(env, repo, await makePatch(repo));
            const fake = fakeEnvironment(options);
            const result = await validateApprovedPatch(
              request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment, dependencySource: source }),
            );
            return { result, fake };
          };
          const good = await run({});
          assert.equal(good.result.status, "validation_simulated", good.result.reason);
          assert.equal(good.result.validation.dependencies?.status, "verified");
          assert.equal(good.fake.log.received?.hasNodeModules, true);
          const record = good.result.validation.attestation!.record!;
          assert.equal((record.dependencies as { treeSha256: string }).treeSha256, good.result.validation.dependencies?.treeSha256);

          const tampered = await run({ transfer: { tamper: "dependencies" } });
          assert.equal(tampered.result.status, "validation_blocked", tampered.result.reason);
          assert.match(tampered.result.reason, /node_modules differs from the verified dependency tree/);
          assert.deepEqual(tampered.fake.log.ran, []);
        });
      },
      { extraFiles: { "package.json": `${JSON.stringify(pkg, null, 2)}\n`, "package-lock.json": `${JSON.stringify(lock, null, 2)}\n` } },
    );
  } finally {
    await rm(sourceRoot, { recursive: true, force: true });
  }
});

test("[simulated] an interrupted runner, a missing suite result, or a failed or timed-out suite never passes", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const expectAll = (overrides: Record<string, string>) => REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, overrides[script] ?? "passed"]);
      const cases: [string, FakeRunnerOptions, PatchValidationResult["status"], Record<string, string>][] = [
        ["runner interrupted", { interruptAt: "test:investigate" }, "validation_blocked", { "test:investigate": "blocked", "test:coding": "not_run" }],
        ["missing suite result", { dropResultAt: "test:app" }, "validation_blocked", { "test:app": "blocked", "test:approvals": "not_run", "test:investigate": "not_run", "test:coding": "not_run" }],
        ["failed suite", { results: { "test:approvals": { exitCode: 1, stdout: "not ok 1 - x\n# tests 1\n# pass 0\n# fail 1\n" } } }, "validation_failed", { "test:approvals": "failed" }],
        ["timed-out suite", { results: { "test:coding": { exitCode: null, timedOut: true, stdout: "" } } }, "validation_failed", { "test:coding": "timed_out" }],
      ];
      for (const [name, options, status, overrides] of cases) {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const fake = fakeEnvironment(options);
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment }));
        assert.equal(result.status, status, `${name}: ${result.reason}`);
        assert.notEqual(result.validation.status, "passed", name);
        assert.deepEqual(result.validation.commands.map((command) => [command.script, command.status]), expectAll(overrides), name);
        for (const command of result.validation.commands.filter((entry) => entry.status !== "passed")) {
          assert.ok(command.reason, `${name}: ${command.script} has no reason`);
        }
        assert.equal(result.sonar.status, "not_checked", name);
        assert.equal(fake.log.destroyed, true, name);
      }
    });
  });
});

test("[simulated] a crashed runner or a runner that cannot prove its cleanup fails validation, visibly", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const statuses = (overrides: Record<string, string>, fallback = "passed") =>
        REQUIRED_VALIDATION_SCRIPTS.map((script) => [script, overrides[script] ?? fallback]);
      const cases: [string, FakeRunnerOptions, (string[])[], RegExp][] = [
        ["driver crashed mid-suite", { crashAt: "test:investigate" }, statuses({ "test:investigate": "failed", "test:coding": "not_run" }), /test:investigate failed/],
        ["suite left processes behind", { survivorsAt: "test:app" }, statuses({ "test:app": "failed", "test:approvals": "not_run", "test:investigate": "not_run", "test:coding": "not_run" }), /test:app failed/],
        ["destroy failed after a clean run", { destroyFails: true }, statuses({}), /could not prove it was cleaned up.*simulated VM delete failure/],
        ["destroy failed after a refused transfer", { destroyFails: true, transfer: { tamper: "workspace" } }, statuses({}, "failed"), /cleanup failed: runner session .* was not destroyed/],
      ];
      for (const [name, options, expected, pattern] of cases) {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const fake = fakeEnvironment(options);
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment }));
        assert.equal(result.status, "validation_failed", `${name}: ${result.reason}`);
        assert.equal(result.validation.status, "failed", name);
        assert.deepEqual(result.validation.commands.map((command) => [command.script, command.status]), expected, name);
        const visible = `${result.reason} ${result.validation.commands.map((command) => command.reason ?? "").join(" ")}`;
        assert.match(visible, pattern, name);
        assert.equal(result.sonar.status, "not_checked", name);
        assert.equal(result.cleanup.cloneRemoved, true, name);
        if (options.destroyFails) {
          assert.equal(fake.log.destroyed, false, name);
          assert.equal(fake.log.leftovers.length, 1, `${name}: the simulated stuck runner left its workspace`);
          if (!options.transfer) assert.ok(result.cleanup.problems.some((problem) => /validation environment cleanup failed/.test(problem)), name);
          for (const leftover of fake.log.leftovers) await rm(leftover, { recursive: true, force: true });
        } else {
          assert.equal(fake.log.destroyed, true, name);
        }
        assertNoRelease(result);
      }
    });
  });
});

test("[simulated] tampered, stale, duplicated, incomplete, or mismatched runner evidence fails validation", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      type Evidence = Record<string, unknown> & { suites: Record<string, unknown>[]; candidate: Record<string, unknown> };
      const cases: [string, NonNullable<FakeRunnerOptions["evidence"]>, RegExp][] = [
        ["changed after sealing", { tamper: (e) => { (e as Evidence).suites[0]!.exitCode = 1; } }, /tampered/],
        ["from another session", { staleNonce: true }, /stale/],
        ["suite reported twice", { duplicate: "typecheck" }, /duplicated: typecheck/],
        ["suite missing", { omit: "test:coding" }, /incomplete: no result for test:coding/],
        ["not marked complete", { incomplete: true }, /incomplete: the runner did not mark/],
        ["another candidate", { reseal: (e) => { (e as Evidence).candidate.revision = "a".repeat(40); } }, /mismatched: .*different candidate/],
        ["another runner", { reseal: (e) => { e.runner = { ...FAKE_RUNNER_IDENTITY, version: "6.6.6" }; } }, /mismatched: .*different runner/],
        ["output disagrees with the host", { reseal: (e) => { (e as Evidence).suites[1]!.outputSha256 = "0".repeat(64); } }, /mismatched: test:app/],
      ];
      for (const [name, evidenceOptions, pattern] of cases) {
        const evidence = await writeEvidence(env, repo, await makePatch(repo));
        const fake = fakeEnvironment({ evidence: evidenceOptions });
        const result = await validateApprovedPatch(request(env, repo, evidence, { approvalId: await approve(env, evidence.binding), environment: fake.environment }));
        assert.equal(result.status, "validation_failed", `${name}: ${result.reason}`);
        assert.equal(result.validation.status, "failed", name);
        assert.match(result.reason, /evidence was rejected/, name);
        const attestation = result.validation.attestation!;
        assert.equal(attestation.verified, false, name);
        assert.match(attestation.problems.join("; "), pattern, `${name}: ${attestation.problems.join("; ")}`);
        assert.ok(result.validation.commands.every((command) => command.status === "passed"), name);
        assert.equal(result.sonar.status, "not_checked", name);
      }
    });
  });
});

test("the isolated validation Omega tool takes no model input, ignores any local environment, and without a runner is blocked without consuming the approval", async () => {
  await withRepo(async (repo) => {
    await withEnv(async (env) => {
      const evidence = await writeEvidence(env, repo, await makePatch(repo));
      const approvalId = await approve(env, evidence.binding);
      const runner = await discoverTrustedRunner(join(env.storeDir, "..", "no-runner.json"));
      const options = { ...request(env, repo, evidence, { approvalId }), runner } as unknown as IsolatedValidationToolOptions;
      assert.ok("environment" in options, "the fixture passes a local environment the tool must ignore");
      const { tools } = createIsolatedValidationTools(options);
      const [isolatedTool] = tools;
      assert.equal(isolatedTool!.name, ISOLATED_VALIDATION_TOOL_NAME);
      const run = async (input: JsonObject) => (await isolatedTool!.execute(input, {} as never)) as unknown as PatchValidationToolOutcome;
      const modelInputs: JsonObject[] = [{ runner: "attacker-runner" }, { command: "npm publish" }, { approvalId: "approval_x" }, { revision: "0".repeat(40) }, { dependencySource: "/" }];
      for (const input of modelInputs) {
        const refused = await run({ callId: "call_1", ...input });
        assert.equal(refused.status, "refused");
        assert.match(refused.reason, /operator-bound/);
      }
      const outcome = (await run({ callId: "call_2" })) as PatchValidationResult;
      assert.equal(outcome.status, "validation_blocked", outcome.reason);
      assert.match(outcome.reason, /No isolated runner is configured/);
      assert.equal(outcome.approval.consumed, false);
      assert.equal(await isConsumed(env, evidence, approvalId), false);
      assert.equal((await run({ callId: "call_3" })).status, "refused");

      assert.deepEqual(buildPatchValidationAgentSpec({ isolated: true }).tools, [ISOLATED_VALIDATION_TOOL_NAME]);
      const call = (name: string) => ({ id: `call_${name}`, name, arguments: {} });
      const workflow = await runPatchValidationWorkflow({
        ...request(env, repo, evidence, { approvalId }),
        isolatedRunner: runner,
        model: "scripted:stage5-isolated",
        provider: scriptedModel({
          id: "scripted:stage5-isolated",
          turns: [
            { toolCalls: [call(ISOLATED_VALIDATION_TOOL_NAME)] },
            JSON.stringify({ status: "validation_blocked", validation: "blocked", sonar: "not_checked", summary: "No isolated runner is configured." }),
          ],
        }),
      });
      assert.equal(workflow.status, "completed", workflow.reason ?? undefined);
      assert.deepEqual(workflow.toolsCalled, [ISOLATED_VALIDATION_TOOL_NAME]);
      assert.equal((workflow.validation as PatchValidationResult).status, "validation_blocked");
      assert.equal(await isConsumed(env, evidence, approvalId), false);
    });
  });
});
