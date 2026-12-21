import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { closeSync, openSync } from "node:fs";
import { mkdir, mkdtemp, readdir, readFile, realpath, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { after, test } from "node:test";
import { ApprovalRejectedError, HUMAN_CONFIRMATION, consumeApproval, verifyApproval } from "./approvals.js";
import { PATCH_BINDING_SCHEMA, assertApprovalPostdatesCoding, patchApprovalLookup, type PatchBinding } from "./patch-approvals.js";
import { GITHUB_FULL_NAME, SONAR_PROJECT_KEY } from "./sonar-tools.js";
import { shortTempRoot } from "./validation-environment.js";

const NIGHTWATCH_ROOT = resolve(".");
const TSX_CLI = join(NIGHTWATCH_ROOT, "node_modules", "tsx", "dist", "cli.mjs");
const APPROVE_CLI = join(NIGHTWATCH_ROOT, "approve-cli.ts");
const PROMPT = `Type ${HUMAN_CONFIRMATION} to approve this exact task: `;
const REAL_APPROVAL_STORE = join(homedir(), ".config", "nightwatch-sre", "approvals");

async function storeListing(directory: string): Promise<string> {
  const names = await readdir(directory).catch(() => [] as string[]);
  const stamps = await Promise.all(names.sort().map(async (name) => `${name}:${(await stat(join(directory, name))).mtimeMs}`));
  return stamps.join("\n");
}

const REAL_STORE_AT_START = await storeListing(REAL_APPROVAL_STORE);

after(async () => {
  assert.equal(await storeListing(REAL_APPROVAL_STORE), REAL_STORE_AT_START, "the real approval store changed");
});

interface Sandbox {
  readonly root: string;
  readonly home: string;
  readonly work: string;
  readonly runs: string;
  readonly storeDir: string;
  readonly keyPath: string;
}

/** A throwaway HOME (approval store and key) and working directory (runs/, no .env) for one CLI run. */
async function withCliSandbox(run: (sandbox: Sandbox) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(await shortTempRoot(), "nwc-"));
  const home = join(root, "home");
  const work = join(root, "work");
  const runs = join(work, "runs");
  await mkdir(home, { mode: 0o700 });
  await mkdir(join(root, "t"), { mode: 0o700 });
  await mkdir(runs, { recursive: true });
  const config = join(home, ".config", "nightwatch-sre");
  try {
    await run({ root, home, work, runs, storeDir: join(config, "approvals"), keyPath: join(config, "approval-hmac.key") });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

interface WrittenEvidence {
  readonly workflowPath: string;
  readonly patchPath: string;
  readonly binding: PatchBinding;
  readonly endedAt: string;
}

/** Stage 1 worker and Stage 2 workflow evidence for a synthetic patch (no live patch is involved). */
async function writeEvidence(sandbox: Sandbox, overrides: { readonly worker?: Record<string, unknown> } = {}): Promise<WrittenEvidence> {
  const file = "nightwatch-sonar-finding.ts";
  const revision = createHash("sha1").update(randomUUID()).digest("hex");
  const patch = `diff --git a/${file} b/${file}\nindex ${"a".repeat(40)}..${"b".repeat(40)} 100644\n--- a/${file}\n+++ b/${file}\n@@ -1 +1 @@\n-export const same = (value: number) => value > value;\n+export const same = (value: number, limit: number) => value > limit;\n`;
  const patchSha256 = createHash("sha256").update(patch).digest("hex");
  const stamp = `${new Date().toISOString().replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}`;
  const patchPath = join(await realpath(sandbox.runs), `${stamp}-tirion-code.patch`);
  const workerPath = join(await realpath(sandbox.runs), `${stamp}-tirion-code-changes_ready.jsonl`);
  const workflowPath = join(await realpath(sandbox.runs), `${stamp}-sonar-coding-workflow.jsonl`);
  const runId = `run_${randomUUID()}`;
  const endedAt = new Date(Date.now() - 60_000).toISOString();
  const issue = { key: "AZ-cli-test-s1764", rule: "typescript:S1764" };
  await writeFile(patchPath, patch, { mode: 0o600 });
  const worker = {
    type: "tirion.code", status: "changes_ready", reason: null,
    startedAt: new Date(Date.parse(endedAt) - 30_000).toISOString(), endedAt, runId, traceId: `trace_${randomUUID()}`, mode: "build",
    issue: { ...issue, file, line: 1, sonarProjectKey: SONAR_PROJECT_KEY },
    revision, rootCommits: [revision], allowedFiles: [file],
    diff: { files: [], additions: 1, deletions: 1, patchBytes: Buffer.byteLength(patch), patchSha256 },
    patchPath, original: { head: revision, unchanged: true }, worktreeRemoved: true, applied: false, pushed: false,
    ...overrides.worker,
  };
  await writeFile(workerPath, `${JSON.stringify(worker)}\n`, { mode: 0o600 });
  const workflow = {
    type: "sonar.coding.workflow", status: "completed", pullRequest: "1", repository: GITHUB_FULL_NAME,
    toolsCalled: ["search_sonar_issues", "run_tirion_coding_worker"],
    coding: {
      status: "changes_ready", rejection: null, issue: { ...issue, file },
      repository: { name: GITHUB_FULL_NAME, pullRequest: "1", verifiedRevision: revision, sonarRevision: revision, githubHeadSha: revision },
      tirion: { runId }, patchSha256, patchPath, evidencePath: workerPath, readyForReview: true,
      applied: false, pushed: false, merged: false, approvalConsumed: false,
    },
    applied: false, pushed: false, merged: false, approvalConsumed: false,
  };
  await writeFile(workflowPath, `${JSON.stringify(workflow)}\n`, { mode: 0o600 });
  return {
    workflowPath,
    patchPath,
    endedAt,
    binding: {
      schema: PATCH_BINDING_SCHEMA, repository: GITHUB_FULL_NAME, pullRequest: "1", issueKey: issue.key, rule: issue.rule,
      revision, allowedFiles: [file], codingRunId: runId, patchSha256,
    },
  };
}

interface CliResult {
  readonly code: number | null;
  readonly output: string;
  readonly prompted: boolean;
}

/**
 * Runs `approve create-patch` as a separate process. With `typed`, the CLI gets a real pseudo-terminal (macOS
 * `script`) and the text is typed only after the confirmation prompt appears, as a person would.
 */
async function runCli(sandbox: Sandbox, args: readonly string[], typed?: string): Promise<CliResult> {
  const env = { PATH: "/usr/bin:/bin", HOME: sandbox.home, TMPDIR: join(sandbox.root, "t"), LANG: "C" };
  const cli = [process.execPath, TSX_CLI, APPROVE_CLI, "create-patch", ...args];
  const outputFile = join(sandbox.root, `cli-${randomUUID()}.out`);
  const fd = openSync(outputFile, "w");
  const child = typed === undefined
    ? spawn(cli[0]!, cli.slice(1), { cwd: sandbox.work, env, stdio: ["pipe", fd, fd] })
    : spawn("/bin/sh", ["-c", 'cat | exec /usr/bin/script -q /dev/null "$@"', "sh", ...cli], { cwd: sandbox.work, env, stdio: ["pipe", fd, fd] });
  const input = child.stdin!;
  let prompted = false;
  const poll = setInterval(() => {
    void readFile(outputFile, "utf8").then((text) => {
      if (typed !== undefined && !prompted && text.includes(PROMPT)) {
        prompted = true;
        input.write(`${typed}\r`);
        setTimeout(() => input.end(), 300);
      } else if (/Rejection evidence:|"evidencePath"/.test(text)) {
        input.end();
      }
    });
  }, 50);
  const killer = setTimeout(() => child.kill("SIGKILL"), 60_000);
  const code = await new Promise<number | null>((done) => child.on("exit", (exit) => done(exit)));
  clearInterval(poll);
  clearTimeout(killer);
  input.end();
  closeSync(fd);
  const output = (await readFile(outputFile, "utf8")).replace(/\r/g, "");
  return { code, output, prompted: prompted || output.includes(PROMPT) };
}

async function approvalsIn(sandbox: Sandbox): Promise<string[]> {
  return (await readdir(sandbox.storeDir).catch(() => [] as string[])).filter((name) => name.endsWith(".json"));
}

test("[real CLI, no TTY] create-patch refuses a non-interactive caller before showing or creating anything", async () => {
  await withCliSandbox(async (sandbox) => {
    const evidence = await writeEvidence(sandbox);
    const result = await runCli(sandbox, ["--actor", "keerthana", "--coding-evidence", evidence.workflowPath]);
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /requires an interactive human terminal/);
    assert.equal(result.prompted, false);
    assert.doesNotMatch(result.output, /patch sha256/);
    assert.deepEqual(await approvalsIn(sandbox), []);
  });
});

test("[real CLI, PTY] create-patch shows the exact binding and creates an approval only for the exact phrase", async () => {
  await withCliSandbox(async (sandbox) => {
    const evidence = await writeEvidence(sandbox);
    const args = ["--actor", "keerthana", "--coding-evidence", evidence.workflowPath];

    for (const typed of ["i approve this task", "I APPROVE", "yes", ""]) {
      const wrong = await runCli(sandbox, args, typed);
      assert.equal(wrong.code, 1, `${JSON.stringify(typed)}: ${wrong.output}`);
      assert.equal(wrong.prompted, true);
      assert.match(wrong.output, /confirmation phrase is missing or incorrect/);
      assert.deepEqual(await approvalsIn(sandbox), [], `${JSON.stringify(typed)} created an approval`);
    }

    const agent = await runCli(sandbox, ["--actor", "tirion", "--coding-evidence", evidence.workflowPath], HUMAN_CONFIRMATION);
    assert.equal(agent.code, 1, agent.output);
    assert.match(agent.output, /cannot create or grant their own approval/);
    assert.deepEqual(await approvalsIn(sandbox), []);

    const created = await runCli(sandbox, args, HUMAN_CONFIRMATION);
    assert.equal(created.code, 0, created.output);
    const { binding } = evidence;
    const shown = created.output.slice(0, created.output.indexOf(PROMPT));
    for (const line of [
      "You are approving ONE local apply-and-validate run of this exact patch (no push, pull request, merge, or deploy):",
      `  repository:    ${binding.repository} pull request ${binding.pullRequest}`,
      `  revision:      ${binding.revision}`,
      `  Sonar issue:   ${binding.issueKey} (${binding.rule})`,
      `  allowed files: ${binding.allowedFiles.join(", ")}`,
      `  coding run:    ${binding.codingRunId}`,
      `  patch sha256:  ${binding.patchSha256}`,
      `  review patch:  ${evidence.patchPath}`,
    ]) {
      assert.ok(shown.includes(line), `the binding shown before the prompt lacks: ${line}`);
    }
    const json = JSON.parse(created.output.slice(created.output.indexOf("{"), created.output.lastIndexOf("}") + 1)) as { status: string; approvalId: string; patchSha256: string };
    assert.equal(json.status, "created");
    assert.equal(json.patchSha256, binding.patchSha256);
    assert.equal((await approvalsIn(sandbox)).length, 1);

    const store = { storeDir: sandbox.storeDir, keyPath: sandbox.keyPath };
    const verified = await verifyApproval(patchApprovalLookup(binding, json.approvalId, store));
    assert.equal(verified.record.actor, "keerthana");
    assert.equal(verified.record.createdBy, "human");

    const expectRejected = async (promise: Promise<unknown>, code: string) =>
      assert.rejects(promise, (error: unknown) => error instanceof ApprovalRejectedError && error.code === code);
    await expectRejected(verifyApproval(patchApprovalLookup({ ...binding, patchSha256: "0".repeat(64) }, json.approvalId, store)), "mismatched");
    await expectRejected(verifyApproval(patchApprovalLookup({ ...binding, revision: "1".repeat(40) }, json.approvalId, store)), "mismatched");
    assert.throws(() => assertApprovalPostdatesCoding(verified.record, new Date(Date.now() + 60_000).toISOString()), /predates the coding run/);
    await consumeApproval(patchApprovalLookup(binding, json.approvalId, store));
    await expectRejected(verifyApproval(patchApprovalLookup(binding, json.approvalId, store)), "reused");
  });
});

test("[real CLI, PTY] create-patch refuses a modified patch file or inconsistent evidence before prompting", async () => {
  await withCliSandbox(async (sandbox) => {
    const modified = await writeEvidence(sandbox);
    await writeFile(modified.patchPath, (await readFile(modified.patchPath, "utf8")).replace("limit;", "limit + 1;"));
    const tampered = await runCli(sandbox, ["--actor", "keerthana", "--coding-evidence", modified.workflowPath], HUMAN_CONFIRMATION);
    assert.equal(tampered.code, 1, tampered.output);
    assert.equal(tampered.prompted, false, "a modified patch must be refused before the prompt");
    assert.match(tampered.output, /no longer matches the hash/);

    const mismatched = await writeEvidence(sandbox, { worker: { runId: `run_${randomUUID()}` } });
    const inconsistent = await runCli(sandbox, ["--actor", "keerthana", "--coding-evidence", mismatched.workflowPath], HUMAN_CONFIRMATION);
    assert.equal(inconsistent.code, 1, inconsistent.output);
    assert.equal(inconsistent.prompted, false);

    const outside = await runCli(sandbox, ["--actor", "keerthana", "--coding-evidence", join(sandbox.root, "elsewhere.jsonl")], HUMAN_CONFIRMATION);
    assert.equal(outside.code, 1, outside.output);
    assert.equal(outside.prompted, false);
    assert.deepEqual(await approvalsIn(sandbox), []);
  });
});
