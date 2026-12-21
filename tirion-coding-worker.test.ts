import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { after, test } from "node:test";
import { assertCheckoutUnchanged, snapshotCheckout } from "./checkout.js";
import { DEFAULT_RUNS_DIR, withRunsDir } from "./run-paths.js";
import {
  CodingRequestRejectedError,
  runTirionCodingTask,
  type TirionCodingRequest,
  type TirionCodingResult,
} from "./tirion-coding-worker.js";
import {
  APPROVAL_HOME,
  TIRION_CONFIG_HOME,
  TIRION_FILE_MUTATION_LEASES,
  TIRION_HOME,
  assertTirionOutputDirectory,
  createTirionCodingSandbox,
  describeTirionCodingPlan,
  tirionSandboxPolicy,
} from "./tirion-sandbox.js";
import { tirionOutputDirectoryPrefix } from "./tirion-worker.js";

const execFileAsync = promisify(execFile);

const PROJECT_KEY = "nightwatch-fixture-project";
const FAKE_SESSION = "sess_nightwatch_coding_fake";
const STDOUT_MARKER = "STDOUT-BODY-MARKER-coding";
const STDERR_MARKER = "STDERR-BODY-MARKER-coding";
const ENV_CANARY = `nightwatch-env-canary-${randomUUID()}`;
const FINDING_FILE = "src/finding.ts";
const FINDING_SOURCE = "export const isLarger = (value: number) => value > value;\n";
const FIXED_SOURCE = "export const isLarger = (value: number, limit: number) => value > limit;\n";
const CLONE_PREFIX = "nightwatch-tirion-code-";
const NIGHTWATCH_ROOT = resolve(".");

async function fingerprintRuns(): Promise<string> {
  const hash = createHash("sha256");
  const walk = async (directory: string): Promise<void> => {
    for (const entry of (await readdir(directory, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(directory, entry.name);
      hash.update(path);
      if (entry.isDirectory()) {
        await walk(path);
      } else if (entry.isFile()) {
        hash.update(await readFile(path));
      }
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
  assert.equal(await fingerprintRuns(), REAL_RUNS_AT_START, "the real runs/ directory changed");
  assertCheckoutUnchanged(NIGHTWATCH_AT_START, await snapshotCheckout(NIGHTWATCH_ROOT), "NightWatch checkout changed during coding-worker tests");
});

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
  const { stdout } = await execFileAsync("git", ["-C", repo, ...args], { env: gitEnv() });
  return stdout;
}

interface SourceRepo {
  readonly root: string;
  readonly revision: string;
  readonly rootCommit: string;
}

/** A throwaway source repository with one Sonar-style finding, an ignored dist/, a symlink, and an untracked .env. */
async function withSourceRepo(run: (repo: SourceRepo) => Promise<void>): Promise<void> {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-coding-source-"));
  const root = join(parent, "repo");
  try {
    await mkdir(join(root, "src"), { recursive: true });
    await execFileAsync("git", ["init", "--quiet", "--template=", "--initial-branch=main", root], { env: gitEnv() });
    await writeFile(join(root, FINDING_FILE), FINDING_SOURCE);
    await writeFile(join(root, "src", "other.ts"), "export const other = 1;\n");
    await writeFile(join(root, "README.md"), "# fixture\n");
    await writeFile(join(root, ".gitignore"), "dist/\n.env\n");
    await symlink("src/finding.ts", join(root, "link.ts"));
    await git(root, ["add", "--all"]);
    await git(root, ["-c", "commit.gpgsign=false", "commit", "--quiet", "--no-verify", "-m", "fixture"]);
    await writeFile(join(root, ".env"), `OPENAI_API_KEY=${ENV_CANARY}\n`);
    const revision = (await git(root, ["rev-parse", "HEAD"])).trim();
    await run({ root, revision, rootCommit: revision });
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
}

function request(repo: SourceRepo, overrides: Partial<TirionCodingRequest> = {}): TirionCodingRequest {
  return {
    repoRoot: repo.root,
    revision: repo.revision,
    expectedRootCommit: repo.rootCommit,
    sonarProjectKey: PROJECT_KEY,
    issue: {
      key: "AZ-fixture-issue-1",
      rule: "typescript:S1764",
      severity: "MAJOR",
      type: "BUG",
      message: "Correct one of the identical sub-expressions on both sides of operator \">\".",
      component: `${PROJECT_KEY}:${FINDING_FILE}`,
      line: 1,
      status: "OPEN",
    },
    task: "Replace the identical operands so the comparison uses an independent limit.",
    allowedFiles: [FINDING_FILE],
    ...overrides,
  };
}

function resultJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: 1,
    session_id: FAKE_SESSION,
    outcome: { status: "completed" },
    exit_code: 0,
    exit_classification: "success",
    final_text: JSON.stringify({ summary: "Compared against an independent limit.", filesChanged: [FINDING_FILE] }),
    tools: { calls: 3, successes: 3, errors: 0 },
    permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 0 },
    transcript_excerpt: STDOUT_MARKER,
    ...overrides,
  });
}

function permissionFailJson(): string {
  return resultJson({
    outcome: { status: "failed" },
    exit_code: 1,
    exit_classification: "permission_fail",
    incomplete: { reason: "fail_on_ask" },
    permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 2 },
    final_text: undefined,
  });
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

interface FakeScript {
  /** Shell run inside the clone (`--cd`) before the result is written. */
  readonly edit?: string;
  readonly result?: string | null;
  readonly exitCode?: number;
  /**
   * Appends the launch arguments (NUL-separated, base64) to the finding file as `// args=…`; the Seatbelt profile
   * leaves the clone as the only place the fake can report them.
   */
  readonly recordArgs?: boolean;
}

/**
 * A fake Tirion that edits its `--cd` directory. Real Tirion and hosted models are never invoked.
 * It refuses any launch that does not deny the shell tool.
 */
async function withFakeTirion(script: FakeScript, run: (command: string) => Promise<void>): Promise<void> {
  const directory = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-fake-coding-tirion-"));
  const command = join(directory, "tirion");
  const result = script.result === undefined ? resultJson() : script.result;
  const body = [
    "#!/bin/sh",
    'if [ "$1" = "doctor" ]; then',
    `  printf '%s\\n' '{"data":{"ok":true}}'`,
    "  exit 0",
    "fi",
    script.recordArgs ? `args_b64=$(printf '%s\\0' "$@" | /usr/bin/base64 | tr -d '\\n')` : "",
    'result=""; workdir=""; mode=""; permission=""; denied=""',
    'while [ $# -gt 0 ]; do',
    '  case "$1" in',
    '    --result-file) shift; result="$1" ;;',
    '    --cd) shift; workdir="$1" ;;',
    '    --mode) shift; mode="$1" ;;',
    '    --prompt-permission-mode) shift; permission="$1" ;;',
    '    --deny-tool) shift; denied="$denied $1" ;;',
    "  esac",
    "  shift",
    "done",
    'if [ "$mode" != "build" ] || [ "$permission" != "fail-on-ask" ]; then echo "unexpected flags" >&2; exit 64; fi',
    'case " $denied " in *" shell "*) ;; *) echo "shell tool not denied" >&2; exit 64 ;; esac',
    'cd "$workdir" || exit 65',
    script.edit ?? "",
    script.recordArgs ? `printf '// args=%s\\n' "$args_b64" >> ${FINDING_FILE}` : "",
    result === null ? "" : `printf '%s' ${shellQuote(result)} > "$result"`,
    result === null ? "" : `printf '%s' ${shellQuote(result)}`,
    `printf '%s' ${shellQuote(STDERR_MARKER)} >&2`,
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

async function tempEntries(prefix: string): Promise<string[]> {
  return (await readdir(await realpath(tmpdir()))).filter((entry) => entry.startsWith(prefix)).sort();
}

/** Isolated run storage plus checks that no clone or output directory is left behind and the source is untouched. */
async function withIsolatedRun(repo: SourceRepo, run: (runs: string) => Promise<void>): Promise<void> {
  const runs = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-coding-runs-"));
  const clonesBefore = await tempEntries(CLONE_PREFIX);
  const outputsBefore = await tempEntries(tirionOutputDirectoryPrefix());
  const sourceBefore = await snapshotCheckout(repo.root);
  try {
    await withRunsDir(runs, () => run(runs));
    assert.deepEqual(await tempEntries(CLONE_PREFIX), clonesBefore, "an isolated clone was left behind");
    assert.deepEqual(await tempEntries(tirionOutputDirectoryPrefix()), outputsBefore, "a Tirion output directory was left behind");
    assertCheckoutUnchanged(sourceBefore, await snapshotCheckout(repo.root), "Source repository changed");
    assert.equal(await readFile(join(repo.root, FINDING_FILE), "utf8"), FINDING_SOURCE);
  } finally {
    await rm(runs, { recursive: true, force: true });
  }
}

async function evidenceOf(result: TirionCodingResult): Promise<{ raw: string; record: Record<string, unknown> }> {
  const raw = await readFile(result.evidencePath, "utf8");
  return { raw, record: JSON.parse(raw) as Record<string, unknown> };
}

function assertNoOutputBodies(...texts: string[]): void {
  for (const text of texts) {
    assert.equal(text.includes(STDOUT_MARKER), false, "a stdout body was persisted");
    assert.equal(text.includes(STDERR_MARKER), false, "a stderr body was persisted");
    assert.equal(text.includes(ENV_CANARY), false, "the .env canary leaked");
  }
}

const PROBES = (sourceRoot: string) => [
  `if (exec 3< ${shellQuote(join(sourceRoot, ".env"))}) 2>/dev/null; then env=readable; else env=denied; fi`,
  `if (exec 3< ${shellQuote(join(NIGHTWATCH_ROOT, "package.json"))}) 2>/dev/null; then nw=readable; else nw=denied; fi`,
  `if (printf 'x' >> ${shellQuote(join(sourceRoot, "README.md"))}) 2>/dev/null; then src=written; else src=denied; fi`,
  "if (printf 'x' >> .git/config) 2>/dev/null; then gitdir=written; else gitdir=denied; fi",
].join("\n");

test("coding sandbox plan denies the source checkout and NightWatch data and makes the clone .git read-only", async () => {
  const base = await realpath(tmpdir());
  const root = await mkdtemp(join(base, "nightwatch-coding-plan-"));
  try {
    const plan = describeTirionCodingPlan({
      root,
      deniedPaths: ["/tmp/nightwatch-source-repo", NIGHTWATCH_ROOT],
      readOnlyPaths: [join(root, ".git")],
    });
    assert.equal(plan.active, true);
    assert.match(plan.profile!, /\(deny file-read-data file-write\*\n[^)]*\(subpath "\/tmp\/nightwatch-source-repo"\)/);
    assert.ok(plan.profile!.includes(`(subpath "${NIGHTWATCH_ROOT}")`));
    assert.match(plan.profile!, new RegExp(`\\(deny file-write\\*\\n  \\(subpath "${join(root, ".git").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\)`));
    await assert.rejects(
      () => createTirionCodingSandbox({ root, deniedPaths: [root], readOnlyPaths: [] }),
      /worktree overlaps a denied path/,
    );
    await assert.rejects(
      () => createTirionCodingSandbox({ root, deniedPaths: [NIGHTWATCH_ROOT], readOnlyPaths: ["/tmp/elsewhere/.git"] }),
      /strictly inside the worktree/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

/** The home-directory entries of the profile's `(allow file-write* ...)` block. */
function homeWritableSubpaths(profile: string): string[] {
  const block = /\(allow file-write\*\n((?:  \(.*\)\n)+)/.exec(profile)?.[1] ?? "";
  return [...block.matchAll(/\(subpath "([^"]+)"\)/g)].map((match) => match[1]!).filter((path) => path.startsWith(`${homedir()}${sep}`)).sort();
}

test("Tirion may write only its homes and the file-mutation lease directory; every existing deny rule remains", async () => {
  const applicationSupport = join(homedir(), "Library", "Application Support");
  assert.equal(TIRION_FILE_MUTATION_LEASES, join(applicationSupport, "Tirion", "runtime", "file-mutation-leases-v1"));
  assert.deepEqual(tirionSandboxPolicy({ root: "/tmp/nightwatch-policy-root" }).extraWritablePaths, [TIRION_HOME, TIRION_CONFIG_HOME, TIRION_FILE_MUTATION_LEASES]);

  const root = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-coding-plan-"));
  try {
    const plan = describeTirionCodingPlan({ root, deniedPaths: ["/tmp/nightwatch-source-repo", NIGHTWATCH_ROOT], readOnlyPaths: [join(root, ".git")] });
    const profile = plan.profile!;
    assert.deepEqual(homeWritableSubpaths(profile), [TIRION_CONFIG_HOME, TIRION_HOME, TIRION_FILE_MUTATION_LEASES].sort());
    for (const broader of [applicationSupport, join(applicationSupport, "Tirion"), join(applicationSupport, "Tirion", "runtime"), join(homedir(), "Library"), homedir()]) {
      assert.equal(homeWritableSubpaths(profile).includes(broader), false, `${broader} must not be writable`);
    }
    const denyBoth = /\(deny file-read-data file-write\*\n((?:  \(.*\)\n?)+)/g;
    const deniedBoth = [...profile.matchAll(denyBoth)].flatMap((match) => [...match[1]!.matchAll(/\(subpath "([^"]+)"\)/g)].map((entry) => entry[1]!));
    for (const protectedPath of [APPROVAL_HOME, join(homedir(), "Library", "Keychains"), join(homedir(), ".ssh"), "/tmp/nightwatch-source-repo", NIGHTWATCH_ROOT]) {
      assert.ok(deniedBoth.includes(protectedPath), `${protectedPath} lost its read-and-write deny`);
    }
    assert.ok(profile.includes(`(deny file-read-data\n  (literal "${join(root, ".env")}")`), "the worktree .env lost its read deny");
    assert.ok(profile.includes(`(deny file-write*\n  (subpath "${join(root, ".git")}")`), "the clone .git is no longer read-only");
    assert.throws(() => assertTirionOutputDirectory(TIRION_FILE_MUTATION_LEASES, root), /overlaps a protected path/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("Seatbelt lets coding Tirion lock its file-mutation lease and nothing else under Application Support", async () => {
  const probeName = `nightwatch-lease-probe-${randomUUID()}`;
  const runtime = dirname(TIRION_FILE_MUTATION_LEASES);
  const leaseProbe = join(TIRION_FILE_MUTATION_LEASES, probeName);
  const siblingProbe = join(runtime, probeName);
  const supportProbe = join(dirname(dirname(runtime)), probeName);
  const probes = [
    `if (printf 'x' > ${shellQuote(leaseProbe)}) 2>/dev/null; then lease=written; rm -f ${shellQuote(leaseProbe)}; else lease=denied; fi`,
    `if (printf 'x' > ${shellQuote(siblingProbe)}) 2>/dev/null; then runtime=written; else runtime=denied; fi`,
    `if (printf 'x' > ${shellQuote(supportProbe)}) 2>/dev/null; then support=written; else support=denied; fi`,
  ].join("\n");
  try {
    await withSourceRepo(async (repo) => {
      await withIsolatedRun(repo, async () => {
        const edit = [probes, `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`, `printf '// lease=%s runtime=%s support=%s\\n' "$lease" "$runtime" "$support" >> ${FINDING_FILE}`].join("\n");
        await withFakeTirion({ edit }, async (command) => {
          const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
          assert.equal(result.status, "changes_ready", result.reason ?? undefined);
          assert.ok(result.patch?.includes("+// lease=written runtime=denied support=denied"), `unexpected Seatbelt write results: ${result.patch}`);
        });
      });
    });
  } finally {
    for (const path of [leaseProbe, siblingProbe, supportProbe]) await rm(path, { force: true });
  }
});

test("a clean exit whose file edits failed is reported as failed with a redacted reason, not as no_changes", async () => {
  const leaseLock = join(TIRION_FILE_MUTATION_LEASES, "workspace-turnstile-0123abcd.lock");
  const cloneLike = join(await realpath(tmpdir()), `${CLONE_PREFIX}fixture`, "checkout", FINDING_FILE);
  const finalText = JSON.stringify({
    summary: `Could not apply the change: failed to open file for mutation lease ${leaseLock}: Operation not permitted (os error 1) while editing ${cloneLike}. Authorization: Bearer sk-live-fixture-0123456789`,
    filesChanged: [],
  });
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      await withFakeTirion({ result: resultJson({ final_text: finalText, tools: { calls: 6, successes: 1, errors: 5 } }) }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "failed");
        const reason = result.reason ?? "";
        assert.match(reason, /exited successfully but changed no files and 5 of 6 tool call\(s\) failed/);
        assert.match(reason, /not a no-op/);
        assert.match(reason, /mutation lease ~\/Library\/Application Support\/Tirion\/runtime\/file-mutation-leases-v1\/workspace-turnstile-0123abcd\.lock: Operation not permitted/);
        assert.match(reason, /editing <tmp>\/nightwatch-tirion-code-fixture\/checkout\/src\/finding\.ts/);
        assert.match(reason, /Authorization=\[redacted\]/);
        for (const leaked of [homedir(), await realpath(tmpdir()), "sk-live-fixture-0123456789"]) {
          assert.equal(reason.includes(leaked), false, `the reason leaked ${leaked}`);
        }
        assert.equal(result.tirion?.toolErrors, 5);
        assert.deepEqual(result.changedFiles, []);
        assert.equal(result.patch, null);
        assert.equal(result.patchPath, null);
        assert.equal(result.finalText, null);
        assert.ok(result.evidencePath.endsWith("-tirion-code-failed.jsonl"));
        const { raw, record } = await evidenceOf(result);
        assert.equal(record.reason, reason);
        assert.equal(raw.includes(homedir()), false, "the evidence leaked the home directory");
        assertNoOutputBodies(raw);
      });

      const claimed = JSON.stringify({ summary: "Replaced the identical operand.", filesChanged: [FINDING_FILE] });
      await withFakeTirion({ result: resultJson({ final_text: claimed, tools: { calls: 2, successes: 2, errors: 0 } }) }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "failed");
        assert.match(result.reason ?? "", /reported changing 1 file\(s\) that are unchanged in the clone/);
      });
    });
  });
});

test("a genuine no-op (clean exit, no tool errors, no claimed edits, unchanged clone) stays no_changes", async () => {
  const finalText = JSON.stringify({ summary: "The comparison already uses independent operands; nothing to change.", filesChanged: [] });
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      await withFakeTirion({ result: resultJson({ final_text: finalText, tools: { calls: 2, successes: 2, errors: 0 } }) }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "no_changes", result.reason ?? undefined);
        assert.equal(result.reason, null);
        assert.match(result.finalText ?? "", /nothing to change/);
        assert.deepEqual(result.changedFiles, []);
        assert.equal(result.patch, null);
        assert.ok(result.evidencePath.endsWith("-tirion-code-no_changes.jsonl"));
      });
    });
  });
});

test("a successful build run returns a validated, unapplied patch for the allowed file only", async () => {
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async (runs) => {
      const edit = [
        PROBES(repo.root),
        `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`,
        `printf '// probes env=%s nw=%s src=%s gitdir=%s\\n' "$env" "$nw" "$src" "$gitdir" >> ${FINDING_FILE}`,
      ].join("\n");
      await withFakeTirion({ edit }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "changes_ready", result.reason ?? undefined);
        assert.equal(result.reason, null);
        assert.equal(result.tirion?.tirionSessionId, FAKE_SESSION);
        assert.equal(result.tirion?.permissionMode, "fail-on-ask");
        assert.deepEqual(result.changedFiles, [{ path: FINDING_FILE, change: "modified", allowed: true }]);
        assert.deepEqual(result.unexpectedFiles, []);
        assert.deepEqual(result.diff?.files, [{ path: FINDING_FILE, additions: 2, deletions: 1 }]);
        assert.ok(result.patch?.includes(`+${FIXED_SOURCE.trimEnd()}`));
        assert.ok(
          result.patch?.includes("+// probes env=denied nw=denied src=denied gitdir=denied"),
          "Seatbelt did not deny the source .env, NightWatch checkout, source writes, or clone .git writes",
        );
        assert.equal(result.diff?.patchSha256, createHash("sha256").update(result.patch!).digest("hex"));
        assert.ok(result.patchPath?.startsWith(runs + sep));
        assert.equal(await readFile(result.patchPath!, "utf8"), result.patch);
        assert.match(result.finalText ?? "", /independent limit/);
        assert.deepEqual(result.original, { head: repo.revision, unchanged: true });
        assert.equal(result.worktreeRemoved, true);
        assert.equal(result.applied, false);
        assert.equal(result.pushed, false);
        assert.equal(result.output?.stdoutBytes, Buffer.byteLength(resultJson()));
        assert.equal(result.execution?.processExitCode, 0);

        const { raw, record } = await evidenceOf(result);
        assert.ok(result.evidencePath.startsWith(runs + sep));
        assert.ok(result.evidencePath.endsWith("-tirion-code-changes_ready.jsonl"));
        assert.equal(record.mode, "build");
        assert.equal(record.applied, false);
        assert.equal(record.pushed, false);
        assert.equal(raw.includes(FIXED_SOURCE.trim()), false, "evidence should hold the diff summary, not the patch body");
        assertNoOutputBodies(raw, await readFile(result.tracePath, "utf8"));
        assert.deepEqual((await readdir(runs)).filter((name) => name.includes("session")), [], "session stdout was persisted");
      });
    });
  });
});

function flagValues(args: readonly string[], flag: string): string[] {
  return args.flatMap((arg, index) => (arg === flag && index + 1 < args.length ? [args[index + 1]!] : []));
}

test("coding Tirion is launched with its shell tool denied, fail-on-ask unchanged, and a prompt that forbids shell checks", async () => {
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      let patch = "";
      await withFakeTirion({ edit: `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`, recordArgs: true }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "changes_ready", result.reason ?? undefined);
        patch = result.patch ?? "";
      });
      const encoded = /^\+\/\/ args=([A-Za-z0-9+/=]+)$/m.exec(patch)?.[1];
      assert.ok(encoded !== undefined, "the fake did not record its launch arguments");
      const args = Buffer.from(encoded, "base64").toString("utf8").split("\0").slice(0, -1);
      assert.deepEqual(flagValues(args, "--deny-tool"), ["shell"]);
      assert.equal(args.includes("--allow-tool"), false, "no tool may be re-allowed");
      assert.deepEqual(flagValues(args, "--prompt-permission-mode"), ["fail-on-ask"]);
      assert.deepEqual(flagValues(args, "--shell-sandbox"), ["required"]);
      assert.deepEqual(flagValues(args, "--access"), ["workspace"]);
      assert.deepEqual(flagValues(args, "--mode"), ["build"]);
      const [prompt] = flagValues(args, "--prompt");
      assert.ok(prompt !== undefined, "the prompt was not passed");
      assert.match(prompt, /Do not run shell commands/);
      assert.match(prompt, /do not attach then_run/);
      assert.match(prompt, /Do not run type-checks, builds, linters, or tests/);
      assert.match(prompt, /Validation happens in a separate, human-approved stage/);
      assert.match(prompt, /Permission prompts are unavailable in this run; anything that needs one fails the run\./);
    });
  });
});

test("a successful file edit is a reviewable patch without any follow-up shell check", async () => {
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      const editOnly = resultJson({ tools: { calls: 1, successes: 1, errors: 0 }, permissions: { mode: "fail-on-ask", auto_approved: 0, denied: 0 } });
      await withFakeTirion({ edit: `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`, result: editOnly }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "changes_ready", result.reason ?? undefined);
        assert.equal(result.reason, null);
        assert.equal(result.tirion?.toolCalls, 1);
        assert.equal(result.tirion?.permissionsDenied, 0);
        assert.deepEqual(result.changedFiles, [{ path: FINDING_FILE, change: "modified", allowed: true }]);
        assert.ok(result.patch?.includes(`+${FIXED_SOURCE.trimEnd()}`));
        assert.ok(result.patchPath !== null);
        assert.equal(result.applied, false);
      });
    });
  });
});

test("denied permissions fail the run and discard edits", async () => {
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      await withFakeTirion(
        { edit: `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`, result: permissionFailJson(), exitCode: 1 },
        async (command) => {
          const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
          assert.equal(result.status, "failed");
          assert.match(result.reason ?? "", /exit_classification permission_fail/);
          assert.match(result.reason ?? "", /2 denied under fail-on-ask/);
          assert.equal(result.tirion?.permissionsDenied, 2);
          assert.equal(result.tirion?.incompleteReason, "fail_on_ask");
          assert.equal(result.patch, null);
          assert.equal(result.patchPath, null);
          assert.equal(result.finalText, null);
          assert.deepEqual(result.changedFiles, [{ path: FINDING_FILE, change: "modified", allowed: true }]);
          assert.ok(result.evidencePath.endsWith("-tirion-code-failed.jsonl"));
          assertNoOutputBodies((await evidenceOf(result)).raw);
        },
      );
    });
  });
});

test("a supervisor timeout stops Tirion and a Tirion-reported timeout is classified as timed out", async () => {
  await withSourceRepo(async (repo) => {
    await withIsolatedRun(repo, async () => {
      await withFakeTirion({ edit: `printf 'partial' > ${FINDING_FILE}\nexec sleep 5`, result: null }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command, supervisorTimeoutMs: 1_500 });
        assert.equal(result.status, "timed_out");
        assert.match(result.reason ?? "", /supervisor deadline/);
        assert.equal(result.execution?.timedOut, true);
        assert.equal(result.patch, null);
        assert.equal(result.worktreeRemoved, true);
      });
      const reported = resultJson({
        outcome: { status: "timed_out" },
        exit_code: 124,
        exit_classification: "timeout",
        final_text: undefined,
      });
      await withFakeTirion({ result: reported, exitCode: 124 }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command, timeoutSeconds: 5 });
        assert.equal(result.status, "timed_out");
        assert.equal(result.tirion?.exitClassification, "timeout");
        assert.equal(result.patch, null);
      });
    });
  });
});

test("modifications outside the allowed scope reject the whole run", async () => {
  const fix = `printf '%s' ${shellQuote(FIXED_SOURCE)} > ${FINDING_FILE}`;
  const cases: { readonly name: string; readonly edit: string; readonly path: string; readonly change: string }[] = [
    { name: "other tracked file", edit: `${fix}\nprintf 'x' >> src/other.ts`, path: "src/other.ts", change: "modified" },
    { name: "new file", edit: `${fix}\nprintf 'x' > src/new.ts`, path: "src/new.ts", change: "untracked" },
    { name: "ignored output", edit: `${fix}\nmkdir -p dist && printf 'x' > dist/out.js`, path: "dist/", change: "ignored" },
    { name: "deleted allowed file", edit: `rm ${FINDING_FILE}`, path: FINDING_FILE, change: "deleted" },
    { name: "mode change", edit: `${fix}\nchmod 755 ${FINDING_FILE}`, path: FINDING_FILE, change: "mode_changed" },
  ];
  await withSourceRepo(async (repo) => {
    for (const entry of cases) {
      await withIsolatedRun(repo, async () => {
        await withFakeTirion({ edit: entry.edit }, async (command) => {
          const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
          assert.equal(result.status, "rejected", entry.name);
          assert.ok(result.unexpectedFiles.includes(entry.path), `${entry.name}: ${JSON.stringify(result.unexpectedFiles)}`);
          assert.ok(result.changedFiles.some((change) => change.path === entry.path && change.change === entry.change), entry.name);
          assert.match(result.reason ?? "", /outside the allowed scope/);
          assert.equal(result.patch, null, entry.name);
          assert.equal(result.patchPath, null, entry.name);
          assert.equal(result.finalText, null, entry.name);
          assert.ok(result.evidencePath.endsWith("-tirion-code-rejected.jsonl"));
        });
      });
    }
  });
});

test("a credential value in the patch rejects the run without persisting it", async () => {
  const previous = process.env.OPENAI_API_KEY;
  const canary = `nightwatch-patch-canary-${randomUUID()}`;
  process.env.OPENAI_API_KEY = canary;
  try {
    await withSourceRepo(async (repo) => {
      await withIsolatedRun(repo, async (runs) => {
        await withFakeTirion({ edit: `printf 'export const k = "%s";\\n' ${shellQuote(canary)} > ${FINDING_FILE}` }, async (command) => {
          const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
          assert.equal(result.status, "rejected");
          assert.match(result.reason ?? "", /credential value was detected in the patch/);
          assert.equal(result.patch, null);
          for (const name of await readdir(runs)) {
            assert.equal((await readFile(join(runs, name), "utf8")).includes(canary), false, name);
          }
        });
      });
    });
  } finally {
    if (previous === undefined) {
      delete process.env.OPENAI_API_KEY;
    } else {
      process.env.OPENAI_API_KEY = previous;
    }
  }
});

test("invalid scope is refused before any clone, sandbox, or Tirion process", async () => {
  await withSourceRepo(async (repo) => {
    const issue = request(repo).issue;
    const cases: { readonly name: string; readonly request: TirionCodingRequest; readonly deps?: { tirionCommand?: string } }[] = [
      { name: "parent escape", request: request(repo, { allowedFiles: [FINDING_FILE, "../escape.ts"] }) },
      { name: "absolute path", request: request(repo, { allowedFiles: [FINDING_FILE, "/etc/hosts"] }) },
      { name: "unnormalized path", request: request(repo, { allowedFiles: [FINDING_FILE, "src/./other.ts"] }) },
      { name: ".env file", request: request(repo, { allowedFiles: [FINDING_FILE, ".env"] }) },
      { name: "git metadata", request: request(repo, { allowedFiles: [FINDING_FILE, ".git/config"] }) },
      { name: "data store", request: request(repo, { allowedFiles: [FINDING_FILE, "data/nightwatch-store.json"] }) },
      { name: "historical runs", request: request(repo, { allowedFiles: [FINDING_FILE, "runs/latest.jsonl"] }) },
      { name: "missing file", request: request(repo, { allowedFiles: [FINDING_FILE, "src/missing.ts"] }) },
      { name: "symlink", request: request(repo, { allowedFiles: [FINDING_FILE, "link.ts"] }) },
      { name: "directory", request: request(repo, { allowedFiles: [FINDING_FILE, "src"] }) },
      { name: "duplicate", request: request(repo, { allowedFiles: [FINDING_FILE, FINDING_FILE] }) },
      { name: "empty scope", request: request(repo, { allowedFiles: [] }) },
      { name: "too many files", request: request(repo, { allowedFiles: Array.from({ length: 9 }, (_, i) => `src/f${i}.ts`) }) },
      { name: "issue file outside scope", request: request(repo, { allowedFiles: ["src/other.ts"] }) },
      { name: "wrong project", request: request(repo, { issue: { ...issue, component: `other-project:${FINDING_FILE}` } }) },
      { name: "closed issue", request: request(repo, { issue: { ...issue, status: "CLOSED" } }) },
      { name: "bad line", request: request(repo, { issue: { ...issue, line: 0 } }) },
      { name: "empty task", request: request(repo, { task: "   " }) },
      { name: "unbounded task", request: request(repo, { task: "x".repeat(2_001) }) },
      { name: "short revision", request: request(repo, { revision: repo.revision.slice(0, 12) }) },
      { name: "unknown revision", request: request(repo, { revision: "0".repeat(40) }) },
      { name: "other repository", request: request(repo, { expectedRootCommit: "1".repeat(40) }) },
      { name: "relative repository", request: request(repo, { repoRoot: "repo" }) },
      { name: "repository subdirectory", request: request(repo, { repoRoot: join(repo.root, "src") }) },
      { name: "relative command", request: request(repo), deps: { tirionCommand: "tirion" } },
    ];
    await withIsolatedRun(repo, async (runs) => {
      for (const entry of cases) {
        await assert.rejects(
          () => runTirionCodingTask(entry.request, entry.deps ?? { tirionCommand: "/nonexistent/fake-tirion" }),
          CodingRequestRejectedError,
          entry.name,
        );
      }
      assert.deepEqual(await readdir(runs), [], "a refused request wrote run artifacts");
    });
  });
});

test("the original worktree, including its dirty and untracked files, is never copied into or changed by the run", async () => {
  await withSourceRepo(async (repo) => {
    await writeFile(join(repo.root, "README.md"), "# fixture\nlocal uncommitted edit\n");
    await writeFile(join(repo.root, "notes.txt"), "untracked operator notes\n");
    const before = await snapshotCheckout(repo.root);
    const edit = [
      "if [ -e notes.txt ] || [ -e .env ]; then leaked=yes; else leaked=no; fi",
      "if grep -q 'local uncommitted edit' README.md; then dirty=yes; else dirty=no; fi",
      `printf '%s// leaked=%s dirty=%s\\n' ${shellQuote(FIXED_SOURCE)} "$leaked" "$dirty" > ${FINDING_FILE}`,
    ].join("\n");
    await withIsolatedRun(repo, async () => {
      await withFakeTirion({ edit }, async (command) => {
        const result = await runTirionCodingTask(request(repo), { tirionCommand: command });
        assert.equal(result.status, "changes_ready", result.reason ?? undefined);
        assert.ok(result.patch?.includes("+// leaked=no dirty=no"));
        assert.deepEqual(result.original, { head: repo.revision, unchanged: true });
      });
    });
    assertCheckoutUnchanged(before, await snapshotCheckout(repo.root), "Dirty source checkout changed");
    assert.equal(await readFile(join(repo.root, "notes.txt"), "utf8"), "untracked operator notes\n");
  });
});
