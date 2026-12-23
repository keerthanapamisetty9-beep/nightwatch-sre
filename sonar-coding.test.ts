import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdtemp, readdir, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { after, test } from "node:test";
import type { JsonObject, ToolDefinition } from "@future-agi/omega-core";
import { installNetworkGuard, scriptedModel } from "@future-agi/omega-core/testing";
import agentJson from "./omega.agent.json" with { type: "json" };
import { INVESTIGATION_TOOL_NAMES } from "./app/agents/investigation-tools.js";
import { assertCheckoutUnchanged, snapshotCheckout } from "./checkout.js";
import { DEFAULT_RUNS_DIR, withRunsDir } from "./run-paths.js";
import {
  CODING_TOOL_NAME,
  activeCodingRunCount,
  buildSonarCodingAgentSpec,
  createSonarCodingTools,
  runSonarCodingWorkflow,
  type CodingToolOutcome,
  type SonarCodingToolOptions,
} from "./sonar-coding.js";
import { GITHUB_FULL_NAME, SONAR_PROJECT_KEY, setSonarFetchForTests } from "./sonar-tools.js";
import type { TirionCodingResult, runTirionCodingTask } from "./tirion-coding-worker.js";
import { runPlanOnlyTirion } from "./tirion-worker.js";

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
const FAKE_SESSION = "sess_nightwatch_stage2_fake";
const MODEL = "scripted:sonar-coding";
const NIGHTWATCH_ROOT = resolve(".");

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
  assertCheckoutUnchanged(NIGHTWATCH_AT_START, await snapshotCheckout(NIGHTWATCH_ROOT), "NightWatch checkout changed during Stage 2 tests");
});

// ---------- fake repository ----------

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

async function withRepo(run: (repo: Repo) => Promise<void>, origin = `https://github.com/${GITHUB_FULL_NAME}.git`): Promise<void> {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage2-source-"));
  const root = join(parent, "repo");
  try {
    await execFileAsync("git", ["init", "--quiet", "--template=", "--initial-branch=main", root], { env: gitEnv() });
    await writeFile(join(root, FILE), SOURCE);
    await writeFile(join(root, "README.md"), "# fixture\n");
    await git(root, ["add", "--all"]);
    await git(root, ["-c", "commit.gpgsign=false", "commit", "--quiet", "--no-verify", "-m", "fixture"]);
    await git(root, ["remote", "add", "origin", origin]);
    const revision = (await git(root, ["rev-parse", "HEAD"])).trim();
    const before = await snapshotCheckout(root);
    await run({ root, revision });
    assertCheckoutUnchanged(before, await snapshotCheckout(root), "Source repository changed");
    assert.equal(await readFile(join(root, FILE), "utf8"), SOURCE);
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
}

async function withRuns(run: (runs: string) => Promise<void>): Promise<void> {
  const runs = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage2-runs-"));
  try {
    await withRunsDir(runs, () => run(runs));
  } finally {
    await rm(runs, { recursive: true, force: true });
  }
}

// ---------- fake Sonar and GitHub ----------

interface FakeIssue {
  key: string;
  rule: string;
  severity: string;
  type: string;
  message: string;
  component: string;
  line: number | null;
  status: string;
}

function issue(overrides: Partial<FakeIssue> = {}): FakeIssue {
  return {
    key: ISSUE_KEY,
    rule: "typescript:S1764",
    severity: "MAJOR",
    type: "BUG",
    message: 'Correct one of the identical sub-expressions on both sides of operator ">".',
    component: `${SONAR_PROJECT_KEY}:${FILE}`,
    line: 1,
    status: "OPEN",
    ...overrides,
  };
}

interface Scenario {
  sonarSha: string;
  githubSha: string;
  headRepo: string;
  issues: FakeIssue[];
  /** Overrides the reported total (to simulate incomplete pagination). */
  total?: number;
  pageSize?: number;
  readonly calls: { issues: number; pulls: number; github: number };
}

function scenario(revision: string, overrides: Partial<Omit<Scenario, "calls">> = {}): Scenario {
  return { sonarSha: revision, githubSha: revision, headRepo: GITHUB_FULL_NAME, issues: [issue()], calls: { issues: 0, pulls: 0, github: 0 }, ...overrides };
}

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

function installFakeSonar(state: Scenario): void {
  setSonarFetchForTests(async (url, init) => {
    const parsed = new URL(url);
    if (parsed.hostname === "sonarcloud.io") {
      assert.equal((init?.headers as Record<string, string>).Authorization, `Bearer ${FAKE_SONAR_TOKEN}`);
    }
    if (parsed.hostname === "sonarcloud.io" && parsed.pathname === "/api/issues/search") {
      state.calls.issues += 1;
      assert.equal(parsed.searchParams.get("pullRequest"), PR, "issue search must stay bound to the operator's PR");
      const page = Number(parsed.searchParams.get("p"));
      const size = state.pageSize ?? Number(parsed.searchParams.get("ps"));
      return json({ total: state.total ?? state.issues.length, issues: state.issues.slice((page - 1) * size, page * size), pullRequest: PR });
    }
    if (parsed.hostname === "sonarcloud.io" && parsed.pathname === "/api/qualitygates/project_status") {
      return json({ projectStatus: { status: "ERROR", conditions: [], pullRequest: PR } });
    }
    if (parsed.hostname === "sonarcloud.io" && parsed.pathname === "/api/project_pull_requests/list") {
      state.calls.pulls += 1;
      return json({ pullRequests: [{ key: PR, branch: "sonar-finding-test", commit: { sha: state.sonarSha } }] });
    }
    if (parsed.hostname === "api.github.com" && parsed.pathname === `/repos/${GITHUB_FULL_NAME}/pulls/${PR}`) {
      state.calls.github += 1;
      return json({
        number: 1,
        state: "open",
        base: { ref: "main", repo: { full_name: GITHUB_FULL_NAME } },
        head: { ref: "sonar-finding-test", sha: state.githubSha, repo: { full_name: state.headRepo } },
      });
    }
    throw new Error(`unexpected fake request: ${url}`);
  });
}

// ---------- fake Tirion CLI ----------

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function resultJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: 1,
    session_id: FAKE_SESSION,
    outcome: { status: "completed" },
    exit_code: 0,
    exit_classification: "success",
    final_text: '{"summary":"Compared against an independent limit.","filesChanged":["nightwatch-sonar-finding.ts"]}',
    permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 0 },
    ...overrides,
  });
}

async function withFakeTirion(
  script: { readonly edit?: string; readonly result?: string | null; readonly exitCode?: number; readonly requireMode?: string },
  run: (command: string) => Promise<void>,
): Promise<void> {
  const directory = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-stage2-fake-tirion-"));
  const command = join(directory, "tirion");
  const result = script.result === undefined ? resultJson() : script.result;
  const body = [
    "#!/bin/sh",
    'if [ "$1" = "doctor" ]; then',
    `  printf '%s\\n' '{"data":{"ok":true}}'`,
    "  exit 0",
    "fi",
    'result=""; workdir=""; mode=""; permission=""; prompt=""; denied=""',
    'while [ $# -gt 0 ]; do',
    '  case "$1" in',
    '    --result-file) shift; result="$1" ;;',
    '    --cd) shift; workdir="$1" ;;',
    '    --mode) shift; mode="$1" ;;',
    '    --prompt-permission-mode) shift; permission="$1" ;;',
    '    --prompt) shift; prompt="$1" ;;',
    '    --deny-tool) shift; denied="$denied $1" ;;',
    "  esac",
    "  shift",
    "done",
    `if [ "$mode" != ${shellQuote(script.requireMode ?? "build")} ] || [ "$permission" != "fail-on-ask" ]; then echo "unexpected flags" >&2; exit 64; fi`,
    'if [ "$mode" = "build" ]; then case " $denied " in *" shell "*) ;; *) echo "shell tool not denied" >&2; exit 64 ;; esac; fi',
    'if [ -n "$workdir" ]; then cd "$workdir" || exit 65; fi',
    script.edit ?? "",
    result === null ? "" : `printf '%s' ${shellQuote(result)} > "$result"`,
    result === null ? "" : `printf '%s' ${shellQuote(result)}`,
    `exit ${script.exitCode ?? 0}`,
    "",
  ].join("\n");
  await writeFile(command, body, "utf8");
  await chmod(command, 0o755);
  try {
    await run(command);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

// ---------- helpers ----------

function toolNamed(tools: readonly ToolDefinition[], name: string): ToolDefinition {
  const found = tools.find((entry) => entry.name === name);
  assert.ok(found, `missing tool ${name}`);
  return found;
}

async function exec(tools: readonly ToolDefinition[], name: string, input: JsonObject = {}): Promise<unknown> {
  return toolNamed(tools, name).execute(input, {} as never);
}

async function codingOutcome(tools: readonly ToolDefinition[], input: JsonObject = { issueKey: ISSUE_KEY }): Promise<CodingToolOutcome> {
  return (await exec(tools, CODING_TOOL_NAME, input)) as CodingToolOutcome;
}

/** A coding-task spy that must not be reached. */
function unreachableWorker(calls: unknown[]): typeof runTirionCodingTask {
  return async (request) => {
    calls.push(request);
    throw new Error("the coding worker must not run for this case");
  };
}

function assertNotApplied(outcome: CodingToolOutcome): void {
  assert.equal(outcome.applied, false);
  assert.equal(outcome.pushed, false);
  assert.equal(outcome.merged, false);
  assert.equal(outcome.approvalConsumed, false);
}

function assertRejected(outcome: CodingToolOutcome, rejection: CodingToolOutcome["rejection"], workerCalls: unknown[]): void {
  assert.equal(outcome.status, "rejected", outcome.reason ?? undefined);
  assert.equal(outcome.rejection, rejection, outcome.reason ?? undefined);
  assert.equal(outcome.readyForReview, false);
  assert.equal(outcome.patchSha256, null);
  assert.equal(outcome.patchPath, null);
  assert.equal(workerCalls.length, 0, "the coding worker ran for a rejected request");
  assertNotApplied(outcome);
}

function session(repo: Repo, overrides: Partial<SonarCodingToolOptions> = {}) {
  return createSonarCodingTools({ pullRequest: PR, repoRoot: repo.root, ...overrides });
}

// ---------- tests ----------

test("Omega selects a verified Sonar issue and Tirion returns an unapplied patch at the verified revision", async () => {
  await withRepo(async (repo) => {
    const state = scenario(repo.revision, { issues: [issue(), issue({ key: "AZ-minor-smell", severity: "MINOR", type: "CODE_SMELL", line: 1 })] });
    installFakeSonar(state);
    await withRuns(async (runs) => {
      await withFakeTirion({ edit: `printf '%s' ${shellQuote(FIXED)} > ${FILE}` }, async (command) => {
        const call = (name: string, args: JsonObject = {}) => ({ id: `call_${name}`, name, arguments: args });
        const provider = scriptedModel({
          id: MODEL,
          turns: [
            { toolCalls: [call("search_sonar_issues")] },
            { toolCalls: [call(CODING_TOOL_NAME, { issueKey: ISSUE_KEY })] },
            JSON.stringify({ selectedIssueKey: ISSUE_KEY, reason: "Identical operands", codingStatus: "changes_ready", readyForReview: true }),
          ],
        });
        const result = await runSonarCodingWorkflow({ pullRequest: PR, repoRoot: repo.root, provider, model: MODEL, codingDeps: { tirionCommand: command } });
        assert.equal(result.status, "completed", result.reason ?? undefined);
        assert.deepEqual(result.toolsCalled, ["search_sonar_issues", CODING_TOOL_NAME]);
        const coding = result.coding!;
        assert.equal(coding.status, "changes_ready", coding.reason ?? undefined);
        assert.equal(coding.readyForReview, true);
        assert.equal(coding.rejection, null);
        assert.deepEqual(
          { key: coding.issue?.key, rule: coding.issue?.rule, severity: coding.issue?.severity, type: coding.issue?.type, file: coding.issue?.file, line: coding.issue?.line },
          { key: ISSUE_KEY, rule: "typescript:S1764", severity: "MAJOR", type: "BUG", file: FILE, line: 1 },
        );
        assert.deepEqual(coding.repository, {
          name: GITHUB_FULL_NAME,
          pullRequest: PR,
          verifiedRevision: repo.revision,
          sonarRevision: repo.revision,
          githubHeadSha: repo.revision,
        });
        assert.equal(coding.tirion.sessionId, FAKE_SESSION);
        assert.match(coding.tirion.runId ?? "", /^run_/);
        assert.match(coding.tirion.traceId ?? "", /^trace_/);
        assert.equal(coding.tirion.executionStatus, "changes_ready");
        assert.deepEqual(coding.changedFiles, [{ path: FILE, change: "modified", allowed: true }]);
        assert.deepEqual(coding.unexpectedFiles, []);
        assert.deepEqual(coding.diff?.files, [{ path: FILE, additions: 1, deletions: 1 }]);
        const patch = await readFile(coding.patchPath!, "utf8");
        assert.equal(coding.patchSha256, createHash("sha256").update(patch).digest("hex"));
        assert.ok(patch.includes(`+${FIXED.trimEnd()}`));
        for (const path of [coding.patchPath!, coding.evidencePath!, result.evidencePath, result.tracePath]) {
          assert.ok(path.startsWith(runs + sep), `${path} escaped isolated run storage`);
        }
        assertNotApplied(coding);

        // Snapshot + fresh re-check, and the revision verified at snapshot time and again before coding.
        assert.equal(state.calls.issues, 2);
        assert.equal(state.calls.pulls, 2);
        assert.equal(state.calls.github, 2);

        const evidence = JSON.parse(await readFile(result.evidencePath, "utf8")) as Record<string, unknown>;
        assert.equal(evidence.type, "sonar.coding.workflow");
        assert.equal(evidence.applied, false);
        assert.equal(evidence.pushed, false);
        assert.equal(evidence.merged, false);
        assert.equal((evidence.coding as CodingToolOutcome).patchSha256, coding.patchSha256);
        assert.equal(JSON.stringify(evidence).includes(FAKE_SONAR_TOKEN), false);
        assert.equal((await readFile(result.tracePath, "utf8")).includes(FAKE_SONAR_TOKEN), false);
      });
    });
  });
});

function codingWorkflowModel(codingStatus: string) {
  const call = (name: string, args: JsonObject = {}) => ({ id: `call_${name}`, name, arguments: args });
  return scriptedModel({
    id: MODEL,
    turns: [
      { toolCalls: [call("search_sonar_issues")] },
      { toolCalls: [call(CODING_TOOL_NAME, { issueKey: ISSUE_KEY })] },
      JSON.stringify({ selectedIssueKey: ISSUE_KEY, reason: "Identical operands", codingStatus, readyForReview: false }),
    ],
  });
}

test("a Tirion run whose edits failed is a failed coding outcome and a failed workflow, never a successful no-op", async () => {
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    await withRuns(async () => {
      const finalText = JSON.stringify({ summary: `Could not apply the change: mutation lease under ${homedir()}/Library/Application Support/Tirion was not permitted.`, filesChanged: [] });
      await withFakeTirion({ result: resultJson({ final_text: finalText, tools: { calls: 6, successes: 1, errors: 5 } }) }, async (command) => {
        const result = await runSonarCodingWorkflow({ pullRequest: PR, repoRoot: repo.root, provider: codingWorkflowModel("no_changes"), model: MODEL, codingDeps: { tirionCommand: command } });
        assert.equal(result.status, "failed");
        assert.match(result.reason ?? "", /^Tirion coding run failed: Tirion exited successfully but changed no files and 5 of 6 tool call\(s\) failed/);
        const coding = result.coding!;
        assert.equal(coding.status, "failed");
        assert.equal(coding.tirion.executionStatus, "failed");
        assert.equal(coding.readyForReview, false);
        assert.equal(coding.patchPath, null);
        assert.match(coding.reason ?? "", /mutation lease under ~\/Library\/Application Support\/Tirion was not permitted/);
        assert.equal((coding.reason ?? "").includes(homedir()), false, "the reason leaked the home directory");
        assertNotApplied(coding);
        const evidence = JSON.parse(await readFile(result.evidencePath, "utf8")) as { status: string; reason: string; coding: CodingToolOutcome };
        assert.equal(evidence.status, "failed");
        assert.equal(evidence.reason, result.reason);
        assert.equal(evidence.coding.reason, coding.reason);
      });
    });
  });
});

test("a genuine Tirion no-op completes the workflow as no_changes", async () => {
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    await withRuns(async () => {
      const finalText = JSON.stringify({ summary: "Nothing to change.", filesChanged: [] });
      await withFakeTirion({ result: resultJson({ final_text: finalText, tools: { calls: 1, successes: 1, errors: 0 } }) }, async (command) => {
        const result = await runSonarCodingWorkflow({ pullRequest: PR, repoRoot: repo.root, provider: codingWorkflowModel("no_changes"), model: MODEL, codingDeps: { tirionCommand: command } });
        assert.equal(result.status, "completed", result.reason ?? undefined);
        assert.equal(result.coding?.status, "no_changes");
        assert.equal(result.coding?.reason, null);
        assert.equal(result.coding?.readyForReview, false);
      });
    });
  });
});

test("a worker no_changes result that carries tool errors is still reported as failed", async () => {
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    const worker = (toolErrors: number): typeof runTirionCodingTask => async (request) =>
      ({ status: "no_changes", reason: null, runId: "run_x", traceId: "trace_x", revision: request.revision, changedFiles: [], unexpectedFiles: [], diff: null, patch: null, patchPath: null, evidencePath: "/tmp/e", tirion: { toolCalls: 4, toolErrors }, execution: null, original: { head: request.revision, unchanged: true } }) as unknown as TirionCodingResult;
    await withRuns(async () => {
      let { tools } = session(repo, { runCodingTask: worker(3) });
      await exec(tools, "search_sonar_issues");
      const failed = await codingOutcome(tools);
      assert.equal(failed.status, "failed");
      assert.equal(failed.tirion.executionStatus, "failed");
      assert.match(failed.reason ?? "", /3 failed tool call\(s\) and changed no files/);
      assert.equal(failed.readyForReview, false);

      ({ tools } = session(repo, { runCodingTask: worker(0) }));
      await exec(tools, "search_sonar_issues");
      const noop = await codingOutcome(tools);
      assert.equal(noop.status, "no_changes");
      assert.equal(noop.reason, null);
    });
  });
});

test("the coding task, scope, and revision come from the verified issue, never from the model", async () => {
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    const requests: Parameters<typeof runTirionCodingTask>[0][] = [];
    const { tools } = session(repo, {
      runCodingTask: async (request) => {
        requests.push(request);
        return { status: "no_changes", reason: null, runId: "run_x", traceId: "trace_x", revision: request.revision, changedFiles: [], unexpectedFiles: [], diff: null, patch: null, patchPath: null, evidencePath: "/tmp/e", tirion: null, execution: null, original: { head: request.revision, unchanged: true } } as unknown as TirionCodingResult;
      },
    });
    await withRuns(async () => {
      await exec(tools, "search_sonar_issues");
      const outcome = await codingOutcome(tools);
      assert.equal(outcome.status, "no_changes");
      assert.equal(outcome.readyForReview, false);
    });
    assert.equal(requests.length, 1);
    const [request] = requests;
    assert.equal(request!.repoRoot, repo.root);
    assert.equal(request!.revision, repo.revision);
    assert.equal(request!.sonarProjectKey, SONAR_PROJECT_KEY);
    assert.deepEqual(request!.allowedFiles, [FILE]);
    assert.equal(request!.issue.key, ISSUE_KEY);
    assert.match(request!.task, /^Resolve SonarQube rule typescript:S1764 reported in nightwatch-sonar-finding\.ts at line 1\./);
  });
});

test("a Sonar revision that does not match the GitHub head is rejected before Tirion", async () => {
  await withRepo(async (repo) => {
    const calls: unknown[] = [];
    installFakeSonar(scenario(repo.revision, { githubSha: "f".repeat(40) }));
    const { tools } = session(repo, { runCodingTask: unreachableWorker(calls) });
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "revision_mismatch", calls);
  });
});

test("stale issues are rejected: the PR moved, the issue was resolved, or the snapshot is too old", async () => {
  await withRepo(async (repo) => {
    const calls: unknown[] = [];

    const moved = scenario(repo.revision);
    installFakeSonar(moved);
    let tools = session(repo, { runCodingTask: unreachableWorker(calls) }).tools;
    await exec(tools, "search_sonar_issues");
    moved.sonarSha = moved.githubSha = "e".repeat(40);
    const movedOutcome = await codingOutcome(tools);
    assertRejected(movedOutcome, "stale_issue", calls);
    assert.match(movedOutcome.reason ?? "", /moved from/);

    const resolved = scenario(repo.revision);
    installFakeSonar(resolved);
    tools = session(repo, { runCodingTask: unreachableWorker(calls) }).tools;
    await exec(tools, "search_sonar_issues");
    resolved.issues = [];
    assertRejected(await codingOutcome(tools), "stale_issue", calls);

    const changed = scenario(repo.revision);
    installFakeSonar(changed);
    tools = session(repo, { runCodingTask: unreachableWorker(calls) }).tools;
    await exec(tools, "search_sonar_issues");
    changed.issues = [issue({ line: 7 })];
    assertRejected(await codingOutcome(tools), "stale_issue", calls);

    installFakeSonar(scenario(repo.revision));
    let clock = 1_000_000;
    tools = session(repo, { runCodingTask: unreachableWorker(calls), now: () => clock, maxSnapshotAgeMs: 60_000 }).tools;
    await exec(tools, "search_sonar_issues");
    clock += 60_001;
    assertRejected(await codingOutcome(tools), "stale_issue", calls);
  });
});

test("closed or resolved issues are rejected", async () => {
  await withRepo(async (repo) => {
    for (const status of ["CLOSED", "RESOLVED", ""]) {
      const calls: unknown[] = [];
      installFakeSonar(scenario(repo.revision, { issues: [issue({ status })] }));
      const { tools } = session(repo, { runCodingTask: unreachableWorker(calls) });
      await exec(tools, "search_sonar_issues");
      assertRejected(await codingOutcome(tools), "closed_issue", calls);
    }
  });
});

test("incomplete Sonar pagination leaves no usable snapshot and a failed re-check is rejected", async () => {
  await withRepo(async (repo) => {
    const calls: unknown[] = [];
    installFakeSonar(scenario(repo.revision, { issues: [issue(), issue({ key: "AZ-2" })], total: 3 }));
    let { tools, state } = session(repo, { runCodingTask: unreachableWorker(calls) });
    await assert.rejects(() => exec(tools, "search_sonar_issues"), /incomplete/);
    assert.equal(state.snapshot, null);
    assertRejected(await codingOutcome(tools), "no_snapshot", calls);

    const recheck = scenario(repo.revision);
    installFakeSonar(recheck);
    ({ tools } = session(repo, { runCodingTask: unreachableWorker(calls) }));
    await exec(tools, "search_sonar_issues");
    recheck.total = 5;
    assertRejected(await codingOutcome(tools), "incomplete_snapshot", calls);

    const earlier = scenario(repo.revision);
    installFakeSonar(earlier);
    ({ tools, state } = session(repo, { runCodingTask: unreachableWorker(calls) }));
    await exec(tools, "search_sonar_issues");
    earlier.total = 9;
    await assert.rejects(() => exec(tools, "search_sonar_issues"), /incomplete/);
    assert.equal(state.snapshot, null, "a failed later search must discard the earlier snapshot");
    assertRejected(await codingOutcome(tools), "no_snapshot", calls);
  });
});

test("wrong repositories are rejected: local clone, GitHub head repo, Sonar project, or verified repository", async () => {
  const calls: unknown[] = [];
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    const { tools } = session(repo, { runCodingTask: unreachableWorker(calls) });
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "wrong_repository", calls);
  }, "https://github.com/someone-else/nightwatch-sre.git");

  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision, { headRepo: "attacker/nightwatch-sre" }));
    let { tools } = session(repo, { runCodingTask: unreachableWorker(calls) });
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "wrong_repository", calls);

    installFakeSonar(scenario(repo.revision, { issues: [issue({ component: `other-project:${FILE}` })] }));
    ({ tools } = session(repo, { runCodingTask: unreachableWorker(calls) }));
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "wrong_repository", calls);

    installFakeSonar(scenario(repo.revision));
    ({ tools } = session(repo, {
      runCodingTask: unreachableWorker(calls),
      resolveRevision: async () => ({ pullRequest: PR, sonarRevision: repo.revision, githubHeadSha: repo.revision, repository: "other/repo", state: "open", baseBranch: "main" }),
    }));
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "wrong_repository", calls);
  });
});

test("invalid and ambiguous issue selections are rejected and model-supplied context is refused", async () => {
  await withRepo(async (repo) => {
    const calls: unknown[] = [];
    installFakeSonar(scenario(repo.revision));
    let { tools } = session(repo, { runCodingTask: unreachableWorker(calls) });
    assertRejected(await codingOutcome(tools), "no_snapshot", calls);
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools, { issueKey: "AZ-invented" }), "invalid_selection", calls);
    assertRejected(await codingOutcome(tools, { issueKey: "  " }), "invalid_selection", calls);
    assertRejected(await codingOutcome(tools, {}), "invalid_selection", calls);
    for (const field of ["revision", "repoRoot", "pullRequest", "allowedFiles", "task", "component", "sha"]) {
      assertRejected(await codingOutcome(tools, { issueKey: ISSUE_KEY, [field]: "x" }), "invalid_selection", calls);
    }
    assertRejected(await codingOutcome(tools, { issueKey: ISSUE_KEY, note: "x" }), "invalid_selection", calls);

    installFakeSonar(scenario(repo.revision, { issues: [issue(), issue({ line: 2 })] }));
    ({ tools } = session(repo, { runCodingTask: unreachableWorker(calls) }));
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "ambiguous_selection", calls);

    installFakeSonar(scenario(repo.revision, { issues: [issue({ component: SONAR_PROJECT_KEY })] }));
    ({ tools } = session(repo, { runCodingTask: unreachableWorker(calls) }));
    await exec(tools, "search_sonar_issues");
    assertRejected(await codingOutcome(tools), "ineligible_issue", calls);
  });
});

test("only one coding run at a time across sessions, and once per session", async () => {
  await withRepo(async (repo) => {
    installFakeSonar(scenario(repo.revision));
    let release!: () => void;
    const gate = new Promise<void>((resolveGate) => (release = resolveGate));
    let started!: () => void;
    const startedSignal = new Promise<void>((resolveStarted) => (started = resolveStarted));
    const slowWorker: typeof runTirionCodingTask = async (request) => {
      started();
      await gate;
      return { status: "no_changes", reason: null, runId: "run_slow", traceId: "trace_slow", revision: request.revision, changedFiles: [], unexpectedFiles: [], diff: null, patch: null, patchPath: null, evidencePath: "/tmp/e", tirion: null, execution: null, original: { head: request.revision, unchanged: true } } as unknown as TirionCodingResult;
    };
    const first = session(repo, { runCodingTask: slowWorker });
    const secondCalls: unknown[] = [];
    const second = session(repo, { runCodingTask: unreachableWorker(secondCalls) });
    await exec(first.tools, "search_sonar_issues");
    await exec(second.tools, "search_sonar_issues");

    const inFlight = codingOutcome(first.tools);
    await startedSignal;
    assert.equal(activeCodingRunCount(), 1);
    const concurrent = await codingOutcome(second.tools);
    assert.equal(concurrent.status, "unavailable");
    assert.equal(secondCalls.length, 0);
    assertNotApplied(concurrent);

    release();
    assert.equal((await inFlight).status, "no_changes");
    assert.equal(activeCodingRunCount(), 0);
    const again = await codingOutcome(first.tools);
    assert.equal(again.status, "refused");
    assert.match(again.reason ?? "", /already been requested/);

    // Two requests issued in the same tick from fresh sessions: exactly one may claim the slot.
    let workerRuns = 0;
    const counted: typeof runTirionCodingTask = async (request) => {
      workerRuns += 1;
      return slowWorker(request);
    };
    const a = session(repo, { runCodingTask: counted });
    const b = session(repo, { runCodingTask: counted });
    await exec(a.tools, "search_sonar_issues");
    await exec(b.tools, "search_sonar_issues");
    const statuses = (await Promise.all([codingOutcome(a.tools), codingOutcome(b.tools)])).map((outcome) => outcome.status).sort();
    assert.deepEqual(statuses, ["no_changes", "unavailable"]);
    assert.equal(workerRuns, 1);
    assert.equal(activeCodingRunCount(), 0);
  });
});

test("Tirion failure, timeout, worker refusal, and a crashing worker are reported without a patch", async () => {
  await withRepo(async (repo) => {
    await withRuns(async () => {
      installFakeSonar(scenario(repo.revision));
      const permission = resultJson({
        outcome: { status: "failed" },
        exit_code: 1,
        exit_classification: "permission_fail",
        incomplete: { reason: "fail_on_ask" },
        permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 1 },
        final_text: undefined,
      });
      await withFakeTirion({ edit: `printf '%s' ${shellQuote(FIXED)} > ${FILE}`, result: permission, exitCode: 1 }, async (command) => {
        const { tools } = session(repo, { codingDeps: { tirionCommand: command } });
        await exec(tools, "search_sonar_issues");
        const outcome = await codingOutcome(tools);
        assert.equal(outcome.status, "failed");
        assert.equal(outcome.tirion.executionStatus, "failed");
        assert.equal(outcome.tirion.exitClassification, "permission_fail");
        assert.equal(outcome.readyForReview, false);
        assert.equal(outcome.patchSha256, null);
        assert.equal(outcome.patchPath, null);
        assert.ok(outcome.evidencePath, "worker evidence is still recorded");
        assertNotApplied(outcome);
      });

      await withFakeTirion({ edit: "exec sleep 5", result: null }, async (command) => {
        const { tools } = session(repo, { codingDeps: { tirionCommand: command, supervisorTimeoutMs: 1_500 } });
        await exec(tools, "search_sonar_issues");
        const outcome = await codingOutcome(tools);
        assert.equal(outcome.status, "timed_out");
        assert.equal(outcome.tirion.timedOut, true);
        assert.equal(outcome.readyForReview, false);
        assert.equal(outcome.patchSha256, null);
      });

      const missing = "d".repeat(40);
      installFakeSonar(scenario(missing));
      await withFakeTirion({}, async (command) => {
        const { tools } = session(repo, { codingDeps: { tirionCommand: command } });
        await exec(tools, "search_sonar_issues");
        const outcome = await codingOutcome(tools);
        assert.equal(outcome.rejection, "worker_refused");
        assert.match(outcome.reason ?? "", /not present in the repository/);
      });

      installFakeSonar(scenario(repo.revision));
      const { tools } = session(repo, {
        runCodingTask: async () => {
          throw new Error("worker crashed");
        },
      });
      await exec(tools, "search_sonar_issues");
      const crashed = await codingOutcome(tools);
      assert.equal(crashed.status, "failed");
      assert.match(crashed.reason ?? "", /worker crashed/);
      assert.equal(activeCodingRunCount(), 0);
    });
  });
});

test("the plan-only Tirion workflow is unchanged and never gains the coding tool", async () => {
  assert.equal((INVESTIGATION_TOOL_NAMES as readonly string[]).includes(CODING_TOOL_NAME), false);
  assert.equal(JSON.stringify(agentJson).includes(CODING_TOOL_NAME), false);
  assert.deepEqual(buildSonarCodingAgentSpec().tools, ["get_sonar_quality_gate", "search_sonar_issues", CODING_TOOL_NAME]);

  await withRepo(async (repo) => {
    await withRuns(async (runs) => {
      const final = JSON.stringify({ proposedFix: "p", relevantFiles: [FILE], reasoning: "r", validationSteps: ["v"] });
      const planResult = resultJson({ final_text: final });
      await withFakeTirion({ result: planResult, requireMode: "plan" }, async (command) => {
        const result = await runPlanOnlyTirion("investigate", { root: repo.root, expectedHead: repo.revision }, { tirionCommand: command });
        assert.equal(result.finalText, final);
        assert.equal(result.checkout.unchanged, true);
        assert.ok(result.evidencePath.startsWith(runs + sep));
      });
    });
  });
});
