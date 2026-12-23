/**
 * GIT INTEGRATION tests: these create and remove temporary detached Git worktrees against the
 * NightWatch repository itself. They make no external network calls, but they briefly touch
 * NightWatch Git worktree metadata.
 *
 * They never run in the offline suites. Run them only on purpose with `npm run test:git-integration`,
 * which sets NIGHTWATCH_GIT_INTEGRATION_TESTS=1; without it every test here is skipped before any
 * Git worktree command is executed.
 */
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { chmod, mkdtemp, readdir, readFile, realpath, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { test } from "node:test";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import {
  assertCheckoutUnchanged,
  assertWorktreeHead,
  createDetachedWorktree,
  parseGitSha,
  removeTemporaryWorktree,
  snapshotCheckout,
} from "./checkout.js";
import { loadLocalEnv } from "./credentials.js";
import {
  escapeMarkdownText,
  prepareVerifiedPullRequestCheckout,
  runInvestigation,
} from "./investigate.js";
import {
  MODEL_STREAM_INTERRUPTED_CODE,
  MONITOR_RECOVERY_NOTICE,
  validateMonitorToolSnapshots,
} from "./monitor-snapshot.js";
import type { RecoveredMonitorResult } from "./quickstart.js";
import { withRunsDir } from "./run-paths.js";
import {
  GITHUB_FULL_NAME,
  setSonarFetchForTests,
} from "./sonar-tools.js";
import { runPlanOnlyTirion, tirionOutputDirectoryPrefix } from "./tirion-worker.js";

installNetworkGuard();

const GIT_INTEGRATION = process.env.NIGHTWATCH_GIT_INTEGRATION_TESTS === "1";
const SKIP_REASON =
  "git integration test: creates a temporary worktree on the NightWatch repository; run `npm run test:git-integration` to opt in";

const SAMPLE_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SAMPLE_PR_BRANCH = "sonar-finding-test";
const SONAR_PROJECT_KEY = "keerthana-m_nightwatch-sre";
const FAKE_TIRION_SESSION = "sess_nightwatch_fake";
const FAKE_FINAL_TEXT = JSON.stringify({
  proposedFix: "Compare against an independent value.",
  relevantFiles: ["nightwatch-sonar-finding.ts"],
  reasoning: "Identical operands always produce the same result.",
  validationSteps: ["npm run typecheck"],
});

async function withIsolatedRuns<T>(fn: (directory: string) => Promise<T>): Promise<T> {
  const directory = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-runs-test-"));
  try {
    return await withRunsDir(directory, () => fn(directory));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function sonarPullRequestListFixture(input?: {
  readonly key?: string;
  readonly branch?: string;
  readonly commitSha?: string | null;
}): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    key: input?.key ?? "12",
    branch: input?.branch ?? SAMPLE_PR_BRANCH,
  };
  if (input?.commitSha !== null) {
    entry.commit = { sha: input?.commitSha ?? SAMPLE_SHA };
  }
  return { pullRequests: [entry] };
}

function githubPullRequestFixture(input?: {
  readonly number?: number;
  readonly state?: string;
  readonly baseRef?: string;
  readonly headRef?: string;
  readonly headSha?: string;
  readonly repo?: string;
}): Record<string, unknown> {
  const repo = input?.repo ?? GITHUB_FULL_NAME;
  return {
    number: input?.number ?? 12,
    state: input?.state ?? "open",
    base: { ref: input?.baseRef ?? "main", repo: { full_name: repo } },
    head: {
      ref: input?.headRef ?? SAMPLE_PR_BRANCH,
      sha: input?.headSha ?? SAMPLE_SHA,
      repo: { full_name: repo },
    },
  };
}

async function withMockFetch(
  handler: (url: string) => Response | Promise<Response>,
  run: () => Promise<void>,
): Promise<void> {
  loadLocalEnv();
  const previousToken = process.env.SONAR_TOKEN;
  if (!process.env.SONAR_TOKEN) {
    process.env.SONAR_TOKEN = "test-token";
  }
  const requested: string[] = [];
  setSonarFetchForTests(async (url) => {
    requested.push(url);
    return handler(url);
  });
  try {
    await run();
    assert.equal(
      requested.every((url) => url.startsWith("https://sonarcloud.io/") || url.startsWith("https://api.github.com/")),
      true,
    );
  } finally {
    setSonarFetchForTests();
    if (previousToken === undefined) {
      delete process.env.SONAR_TOKEN;
    } else {
      process.env.SONAR_TOKEN = previousToken;
    }
  }
}

function recoveredMonitorFixture(input?: { readonly pullRequest?: string | null }): RecoveredMonitorResult {
  const pullRequest = input?.pullRequest ?? null;
  const scope = pullRequest === null ? "main" : "pullRequest";
  const qualityGate = {
    project: SONAR_PROJECT_KEY,
    scope,
    pullRequest,
    qualityGate: "OK",
    conditions: [],
    fetchedAt: "2026-12-18T00:00:00.000Z",
    source: "sonarcloud",
  };
  const issues = {
    project: SONAR_PROJECT_KEY,
    scope,
    pullRequest,
    total: 0,
    returned: 0,
    issues: [],
    fetchedAt: "2026-12-18T00:00:00.000Z",
    source: "sonarcloud",
  };
  const snapshots = validateMonitorToolSnapshots({
    requestedPullRequest: pullRequest,
    qualityGate,
    issues,
  });
  return {
    kind: "recovered",
    runId: "run_test",
    traceId: "trace_test",
    evidencePath: "runs/test-monitor-recovered.jsonl",
    tracePath: "runs/test-trace.json",
    toolSnapshots: snapshots,
    qualityGate: snapshots.qualityGate,
    issues: snapshots.issues,
    recovery: {
      used: true,
      originalFailure: "Simulated stream interruption",
      originalFailureCode: MODEL_STREAM_INTERRUPTED_CODE,
      originalFailureEvidencePath: "runs/test-monitor-failed.jsonl",
      recoveredEvidencePath: "runs/test-monitor-recovered.jsonl",
      snapshotFingerprint: snapshots.fingerprint,
      modelAnswerComplete: false,
    },
    notice: MONITOR_RECOVERY_NOTICE,
  };
}

function fakeResultJson(): string {
  return JSON.stringify({
    schema_version: 1,
    session_id: FAKE_TIRION_SESSION,
    outcome: { status: "completed" },
    exit_code: 0,
    exit_classification: "success",
    final_text: FAKE_FINAL_TEXT,
  });
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

async function withFakeTirion(
  script: { readonly file: string; readonly stdout: string; readonly beforeResult?: string },
  run: (command: string) => Promise<void>,
): Promise<void> {
  const directory = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-fake-tirion-"));
  const command = join(directory, "tirion");
  const body = [
    "#!/bin/sh",
    'if [ "$1" = "doctor" ]; then',
    `  printf '%s\\n' '{"data":{"ok":true}}'`,
    "  exit 0",
    "fi",
    'result=""',
    "while [ $# -gt 0 ]; do",
    '  if [ "$1" = "--result-file" ]; then shift; result="$1"; fi',
    "  shift",
    "done",
    script.beforeResult ?? "",
    `printf '%s' ${shellQuote(script.file)} > "$result"`,
    `printf '%s' ${shellQuote(script.stdout)}`,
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

async function tirionOutputDirectories(): Promise<string[]> {
  const entries = await readdir(await realpath(tmpdir()));
  return entries.filter((entry) => entry.startsWith(tirionOutputDirectoryPrefix())).sort();
}

async function withTirionRunArtifacts(run: (directory: string) => Promise<void>): Promise<void> {
  const outputBefore = await tirionOutputDirectories();
  await withIsolatedRuns(async (directory) => {
    await run(directory);
    assert.deepEqual(await tirionOutputDirectories(), outputBefore, "Tirion output directory was not cleaned up");
  });
}

test(
  "detached PR worktree stays outside the dirty checkout and cleanup removes only the tracked path",
  { skip: GIT_INTEGRATION ? false : SKIP_REASON },
  async () => {
    const repoRoot = resolve(".");
    const before = await snapshotCheckout(repoRoot);
    const head = parseGitSha(before.head);
    const worktree = await createDetachedWorktree({
      repoRoot,
      revision: head,
      pullRequest: "12",
      fetchIfMissing: false,
    });
    try {
      assert.equal(worktree.path.startsWith(repoRoot), false);
      assert.equal(await assertWorktreeHead(worktree.path, head), head);
      await assert.rejects(() => assertWorktreeHead(worktree.path, SAMPLE_SHA), /does not match expected PR revision/);
      const during = await snapshotCheckout(repoRoot);
      assertCheckoutUnchanged(before, during, "Development checkout changed while a PR worktree existed");
      await assert.rejects(
        () =>
          removeTemporaryWorktree({
            repoRoot,
            worktreePath: repoRoot,
            parentPath: repoRoot,
          }),
        /inside the development checkout/,
      );
    } finally {
      await removeTemporaryWorktree({
        repoRoot,
        worktreePath: worktree.path,
        parentPath: worktree.parentPath,
      });
    }
    assert.equal(existsSync(worktree.path), false);
    assert.equal(existsSync(worktree.parentPath), false);
    const after = await snapshotCheckout(repoRoot);
    assertCheckoutUnchanged(before, after, "Development checkout changed after PR worktree cleanup");
    await assert.rejects(
      () =>
        removeTemporaryWorktree({
          repoRoot,
          worktreePath: worktree.path,
          parentPath: worktree.parentPath,
        }),
      /Leftover path:/,
    );
  },
);

test(
  "prepareVerifiedPullRequestCheckout uses the verified revision and leaves the dirty checkout unchanged",
  { skip: GIT_INTEGRATION ? false : SKIP_REASON },
  async () => {
    const repoRoot = resolve(".");
    const before = await snapshotCheckout(repoRoot);
    const head = parseGitSha(before.head);
    await withMockFetch(
      (url) => {
        if (url.includes("project_analyses")) {
          return jsonResponse({ analyses: [{ revision: SAMPLE_SHA }] });
        }
        if (url.includes("project_pull_requests")) {
          return jsonResponse(sonarPullRequestListFixture({ commitSha: head }));
        }
        return jsonResponse(githubPullRequestFixture({ headSha: head }));
      },
      async () => {
        const prepared = await prepareVerifiedPullRequestCheckout("12", { fetchIfMissing: false });
        try {
          assert.equal(prepared.revision.sonarRevision, head);
          assert.equal(await assertWorktreeHead(prepared.worktree.path, head), head);
          const during = await snapshotCheckout(repoRoot);
          assertCheckoutUnchanged(before, during, "Development checkout changed during verified PR checkout preparation");
        } finally {
          await removeTemporaryWorktree({
            repoRoot,
            worktreePath: prepared.worktree.path,
            parentPath: prepared.worktree.parentPath,
          });
        }
      },
    );
    const after = await snapshotCheckout(repoRoot);
    assertCheckoutUnchanged(before, after, "Development checkout changed after verified PR checkout cleanup");
  },
);

test(
  "recovered no_findings investigations do not start Tirion and still verify PR revision",
  { skip: GIT_INTEGRATION ? false : SKIP_REASON },
  async () => {
    const head = parseGitSha((await snapshotCheckout(resolve("."))).head);
    let tirionCalls = 0;
    let prepared = 0;
    await withIsolatedRuns(async (directory) => {
      await withMockFetch(
        (url) => {
          if (url.includes("project_analyses")) {
            return jsonResponse({ analyses: [{ revision: OTHER_SHA }] });
          }
          if (url.includes("project_pull_requests")) {
            return jsonResponse(sonarPullRequestListFixture({ commitSha: head }));
          }
          return jsonResponse(githubPullRequestFixture({ headSha: head }));
        },
        async () => {
          const result = await runInvestigation(
            { pullRequest: "12" },
            {
              runLiveMonitor: async () => recoveredMonitorFixture({ pullRequest: "12" }),
              runPlanOnlyTirion: async () => {
                tirionCalls += 1;
                throw new Error("Tirion should not start for no_findings.");
              },
              prepareVerifiedPullRequestCheckout: async (pullRequest) => {
                prepared += 1;
                return prepareVerifiedPullRequestCheckout(pullRequest, { fetchIfMissing: false });
              },
            },
          );
          assert.equal(result.status, "no_findings");
          const report = await readFile(result.reportPath, "utf8");
          assert.match(report, /Monitor recovery used: true/);
          assert.match(report, /Model answer complete: false/);
          assert.match(report, /Recovery notice:/);
          assert.equal(report.includes(`Monitor run: ${escapeMarkdownText("run_test")}`), true);
          assert.equal(result.reportPath.startsWith(directory + sep), true);
          assert.equal(result.evidencePath.startsWith(directory + sep), true);
        },
      );
      assert.equal(tirionCalls, 0);
      assert.equal(prepared, 1);
    });
  },
);

test(
  "PR worktree Tirion run succeeds without write access to the main checkout runs/",
  { skip: GIT_INTEGRATION ? false : SKIP_REASON },
  async () => {
    const repoRoot = resolve(".");
    const before = await snapshotCheckout(repoRoot);
    const head = parseGitSha(before.head);
    const worktree = await createDetachedWorktree({ repoRoot, revision: head, pullRequest: "12", fetchIfMissing: false });
    const runsProbe = join(resolve("runs"), `tirion-runs-escape-probe-${Date.now()}.txt`);
    try {
      const worktreeBefore = await snapshotCheckout(worktree.path);
      await withTirionRunArtifacts(async () => {
        await withFakeTirion(
          {
            file: fakeResultJson(),
            stdout: fakeResultJson(),
            beforeResult: `printf x > ${shellQuote(runsProbe)} 2>/dev/null`,
          },
          async (command) => {
            const result = await runPlanOnlyTirion(
              "investigate",
              { root: worktree.path, expectedHead: head },
              { tirionCommand: command },
            );
            assert.equal(result.checkout.head, head);
            assert.equal(await readFile(result.resultFile, "utf8"), fakeResultJson());
          },
        );
      });
      assert.equal(existsSync(runsProbe), false, "Tirion wrote into the main checkout runs/");
      assertCheckoutUnchanged(worktreeBefore, await snapshotCheckout(worktree.path), "PR worktree changed");
    } finally {
      await unlink(runsProbe).catch(() => undefined);
      await removeTemporaryWorktree({ repoRoot, worktreePath: worktree.path, parentPath: worktree.parentPath });
    }
    assertCheckoutUnchanged(before, await snapshotCheckout(repoRoot), "Main checkout changed during a PR Tirion run");
  },
);
