/**
 * Real (not simulated) verification of candidate validation on this machine.
 *
 * Snapshots the current NightWatch working tree (without runs/, data/, .env, or credential-like files) into a
 * throwaway repository, makes a disposable clone, copies and verifies the real node_modules against the clone's
 * lockfile, creates the real validation environment, and runs the required suites exactly as patch validation
 * does. With --diagnose it also runs the suites the environment blocks, and attributes each failing test to an
 * environment refusal or to a genuine failure. Nothing outside the temp directories is written.
 *
 *   npm run verify:validation-environment -- [--diagnose] [--out /path/report.json]
 */
import { execFile } from "node:child_process";
import { copyFile, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";
import { redactSecrets } from "../credentials.js";
import { classifySuiteRun, runValidationSuites } from "../patch-validation.js";
import { createIsolatedClone, removeIsolatedClone } from "../tirion-coding-worker.js";
import { prepareDependencies } from "../validation-dependencies.js";
import { REQUIRED_VALIDATION_SUITES, environmentRefusals, localSeatbeltEnvironment } from "../validation-environment.js";

const execFileAsync = promisify(execFile);
const ROOT = resolve(".");
const EXCLUDED = /^(runs|data)\/|(^|\/)(\.env(\.(?!example$)[^/]*)?|\.npmrc|\.netrc|\.git-credentials|id_rsa[^/]*|id_ed25519[^/]*|[^/]*\.pem|[^/]*\.key)$/;
const SUITE_TIMEOUT_MS = 15 * 60_000;

const gitEnv = {
  PATH: "/usr/bin:/bin",
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "NightWatch Verification",
  GIT_AUTHOR_EMAIL: "verification@nightwatch.invalid",
  GIT_COMMITTER_NAME: "NightWatch Verification",
  GIT_COMMITTER_EMAIL: "verification@nightwatch.invalid",
  GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
  GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
};

async function git(cwd: string, args: readonly string[]): Promise<string> {
  return (await execFileAsync("git", ["-C", cwd, ...args], { env: gitEnv, maxBuffer: 64 * 1024 * 1024 })).stdout;
}

interface FailingTest {
  readonly name: string;
  readonly attributedTo: string[];
}

/** Each `not ok` test with the environment refusals found in its own diagnostic block. */
function failingTests(output: string): FailingTest[] {
  const lines = output.split("\n");
  const failures: FailingTest[] = [];
  for (let index = 0; index < lines.length; index += 1) {
    const match = /^not ok \d+ - (.*)$/.exec(lines[index]!);
    if (!match) continue;
    const block: string[] = [];
    for (let next = index + 1; next < lines.length && !/^(ok|not ok) \d+ /.test(lines[next]!) && !/^# Subtest/.test(lines[next]!); next += 1) {
      block.push(lines[next]!);
    }
    const text = block.join("\n");
    const attributedTo: string[] = environmentRefusals(text);
    // Diagnostic hint only (the validation classifier never uses it): Tirion workers report a sandbox they could
    // not start as `sandbox_error` without the underlying refusal text.
    if (attributedTo.length === 0 && /actual: 'sandbox_error'/.test(text)) attributedTo.push("nested-seatbelt (Tirion reported sandbox_error)");
    failures.push({ name: match[1]!, attributedTo });
  }
  return failures;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const diagnose = args.includes("--diagnose");
  const outIndex = args.indexOf("--out");
  const out = outIndex >= 0 ? args[outIndex + 1] : undefined;
  const logsIndex = args.indexOf("--logs");
  const logs = logsIndex >= 0 ? args[logsIndex + 1] : undefined;
  for (const [flag, path] of [["--out", out], ["--logs", logs]] as const) {
    if (path !== undefined && (!isAbsolute(path) || resolve(path).startsWith(`${ROOT}/`))) {
      throw new Error(`${flag} must be an absolute path outside the NightWatch checkout.`);
    }
  }

  const parent = await mkdtemp(join(await realpath(tmpdir()), "nightwatch-verify-snapshot-"));
  const snapshot = join(parent, "repo");
  let clone: Awaited<ReturnType<typeof createIsolatedClone>> | undefined;
  try {
    const files = (await git(ROOT, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]))
      .split("\0")
      .filter((file) => file.length > 0 && !EXCLUDED.test(file));
    for (const file of files) {
      await mkdir(dirname(join(snapshot, file)), { recursive: true });
      await copyFile(join(ROOT, file), join(snapshot, file));
    }
    await execFileAsync("git", ["init", "-q", "--template=", "-b", "main", snapshot], { env: gitEnv });
    await git(snapshot, ["add", "--all"]);
    await git(snapshot, ["-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "verification snapshot"]);
    const revision = (await git(snapshot, ["rev-parse", "HEAD"])).trim();

    clone = await createIsolatedClone(snapshot, revision);
    const dependencies = await prepareDependencies(clone.path, join(ROOT, "node_modules"));
    const environment = await localSeatbeltEnvironment({
      clonePath: clone.path,
      deniedPaths: [ROOT, snapshot],
      readOnlyPaths: [join(clone.path, ".git")],
      timeoutMs: SUITE_TIMEOUT_MS,
    });
    try {
      const validation = await runValidationSuites(clone, revision, environment, SUITE_TIMEOUT_MS);
      const diagnostics = [];
      if (diagnose) {
        for (const suite of REQUIRED_VALIDATION_SUITES) {
          const started = performance.now();
          const run = await environment.run(suite.script, SUITE_TIMEOUT_MS);
          const output = `${run.stdout}\n${run.stderr}`;
          const outcome = classifySuiteRun(suite.script, run);
          const failures = failingTests(output);
          if (logs) {
            await mkdir(logs, { recursive: true, mode: 0o700 });
            await writeFile(join(logs, `${suite.script.replace(/[^a-z0-9]+/g, "_")}.log`), redactSecrets(output), { flag: "wx", mode: 0o600 });
          }
          diagnostics.push({
            script: suite.script,
            declaredRequirements: suite.requires,
            exitCode: run.exitCode,
            timedOut: run.timedOut,
            durationMs: Math.round(performance.now() - started),
            tests: outcome.tests,
            outcomeIfRun: outcome.status,
            refusalsSeen: outcome.refusals,
            failingTests: failures,
            unattributedFailures: failures.filter((failure) => failure.attributedTo.length === 0).map((failure) => failure.name),
          });
        }
      }
      const report = {
        kind: "real-macos-seatbelt-verification",
        simulated: false,
        snapshot: { files: files.length, revision, excluded: "runs/, data/, .env and credential-like files" },
        dependencies,
        environment: environment.info,
        validation: {
          status: validation.status,
          commands: validation.commands.map((command) => ({
            script: command.script,
            status: command.status,
            exitCode: command.exitCode,
            timedOut: command.timedOut,
            durationMs: command.durationMs,
            tests: command.tests,
            refusals: command.refusals,
            reason: command.reason,
          })),
        },
        ...(diagnose ? { diagnostics } : {}),
      };
      const text = redactSecrets(JSON.stringify(report, null, 2));
      if (out) await writeFile(out, `${text}\n`, { flag: "wx", mode: 0o600 });
      console.log(text);
      if (validation.status !== "passed") process.exitCode = 2;
    } finally {
      await environment.dispose();
    }
  } finally {
    if (clone) await removeIsolatedClone(clone);
    await rm(parent, { recursive: true, force: true });
  }
}

main().catch((error: unknown) => {
  console.error(redactSecrets(error instanceof Error ? error.message : String(error)));
  process.exitCode = 1;
});
