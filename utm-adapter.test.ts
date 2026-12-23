import assert from "node:assert/strict";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { access, appendFile, chmod, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { DRIVER_ID, DRIVER_PATH, type FakeGuestSettings } from "./isolated-runner-driver.test-support.js";
import { RUNNER_CONTRACT, RUNNER_VALIDATION_SCHEMA, isolatedRunnerEnvironment, verifyIsolatedValidationEvidence, workspaceDigest, type TransferBundle, type TrustedRunnerConfig } from "./isolated-runner.js";
import { REQUIRED_VALIDATION_SCRIPTS, overallValidation, type ValidationCommandRecord } from "./patch-validation.js";
import { dependencyTreeDigest, type DependencyReport } from "./validation-dependencies.js";
import { VALIDATION_PLACEHOLDER_ENV, shortTempRoot, suiteOutputSha256, type AttestedCommand, type CandidateIdentity } from "./validation-environment.js";
import {
  AGENT_ARGV,
  GUEST_AGENT_PATH,
  HOST_TOOL_ENV,
  PROTOCOL,
  TEMPLATE,
  UTM_TOOL_PATH,
  callTool,
  createFakeUtm,
  hardenedTemplateConfig,
  startRun,
  toPlistXml,
  type FakeUtm,
  type FakeUtmSettings,
  type PlistValue,
} from "./utm-adapter.test-support.js";

installNetworkGuard();

/*
 * Offline tests of the UTM adapter (runner/nightwatch-utm-tool.mjs) and its guest agent
 * (runner/nightwatch-utm-guest-agent.mjs), with the real runner driver on top. UTM is a fake `utmctl`; the guest is
 * the real guest agent in its simulated-for-tests mode on this Mac. Nothing here is trusted or touches a real VM.
 */

const execFileAsync = promisify(execFile);
const FIVE = REQUIRED_VALIDATION_SCRIPTS;
const PASSING = "# tests 1\\n# pass 1\\n# fail 0\\n# cancelled 0\\n# skipped 0\\n# todo 0\\n";
const SUITE_SCRIPT = `const mode = process.argv[2];
if (mode === "pass") process.stdout.write("${PASSING}");
else if (mode === "fail") { process.stdout.write("# tests 1\\n# pass 0\\n# fail 1\\n"); process.exitCode = 1; }
else if (mode === "hang") setTimeout(() => process.exit(9), 60000);
else if (mode === "inspect") {
  const fs = await import("node:fs");
  process.stdout.write(JSON.stringify({ env: Object.keys(process.env).sort(), home: process.env.HOME, homeEntries: fs.readdirSync(process.env.HOME) }) + "\\n${PASSING}");
}
`;
const SESSION_NAME = () => `nwvm-${randomBytes(16).toString("hex")}`;

type Modes = Partial<Record<string, "pass" | "fail" | "hang" | "inspect">>;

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

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

async function git(cwd: string, args: readonly string[]): Promise<string> {
  return (await execFileAsync("git", ["-C", cwd, ...args], { env: { ...GIT_ENV, HOME: cwd } })).stdout.trim();
}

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
    const digest = await dependencyTreeDigest(join(repo, "node_modules"));
    dependencies = { status: "verified", code: null, problems: [], lockfileSha256: "a".repeat(64), requiredPackages: 1, absentOptionalPackages: 0, treeSha256: digest.sha256, copied: true };
  }
  return { repo, candidate, dependencies };
}

async function stageBundle(fixture: Fixture, nonce: string): Promise<TransferBundle> {
  const directory = await mkdtemp(join(await shortTempRoot(), "nwr-"));
  await chmod(directory, 0o700);
  const workspace = join(directory, "workspace");
  await execFileAsync("git", ["-c", "protocol.file.allow=always", "clone", "--quiet", "--depth", "1", "--no-tags", "--template=", `file://${fixture.repo}`, workspace], { env: { ...GIT_ENV, HOME: directory } });
  await git(workspace, ["remote", "set-head", "origin", "--delete"]);
  await git(workspace, ["remote", "remove", "origin"]);
  await rm(join(workspace, ".git", "logs"), { recursive: true, force: true });
  const config = {
    schema: RUNNER_VALIDATION_SCHEMA,
    nonce,
    candidate: fixture.candidate,
    dependencies: { lockfileSha256: null, treeSha256: null },
    suites: FIVE.map((script) => ({ script, command: ["npm", "run", "--silent", script] })),
    timeoutMs: 60_000,
    environment: { npm_config_update_notifier: "false", npm_config_fund: "false", npm_config_audit: "false", npm_config_offline: "true", CI: "1", LC_ALL: "C", TZ: "UTC", ...VALIDATION_PLACEHOLDER_ENV },
    network: "none",
    home: "disposable",
  };
  const body = `${JSON.stringify(config, null, 2)}\n`;
  await writeFile(join(directory, "validation.json"), body, { mode: 0o600 });
  return { directory, workspace: "workspace", configFile: "validation.json", workspaceSha256: (await workspaceDigest(workspace)).sha256, configSha256: sha256(body) };
}

async function withFakeUtm(settings: FakeUtmSettings, run: (utm: FakeUtm, root: string) => Promise<void>): Promise<void> {
  const utm = await createFakeUtm(settings);
  const root = await mkdtemp(join(await shortTempRoot(), "nwt-"));
  const stagesBefore = (await readdir(await shortTempRoot())).filter((entry) => entry.startsWith("nwr-"));
  try {
    await run(utm, root);
    assert.deepEqual(await utm.vms(), [], "a VM was left behind");
  } finally {
    await utm.cleanup();
    await rm(root, { recursive: true, force: true });
    for (const entry of (await readdir(await shortTempRoot())).filter((name) => name.startsWith("nwr-") && !stagesBefore.includes(name))) {
      await rm(join(await shortTempRoot(), entry), { recursive: true, force: true });
    }
  }
}

interface DriverAnswer {
  readonly code: number | null;
  readonly stderr: string;
  readonly json: Record<string, any> | null;
}

function callDriver(config: TrustedRunnerConfig, op: string, payload: Record<string, unknown> = {}, options: { readonly killAfterMs?: number } = {}): Promise<DriverAnswer> {
  return new Promise((done) => {
    const child = spawn(DRIVER_PATH, [op], { env: { ...HOST_TOOL_ENV, PATH: "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin" }, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    if (options.killAfterMs !== undefined) setTimeout(() => child.kill("SIGTERM"), options.killAfterMs);
    child.on("close", (code) => {
      let json: Record<string, any> | null = null;
      try {
        json = JSON.parse(stdout) as Record<string, any>;
      } catch {}
      done({ code, stderr, json });
    });
    child.stdin.end(JSON.stringify({ contract: RUNNER_CONTRACT, op, vm: config.vm, ...payload }));
  });
}

async function openSession(config: TrustedRunnerConfig): Promise<{ sessionId: string; nonce: string }> {
  const nonce = randomBytes(16).toString("hex");
  const opened = await callDriver(config, "open", { nonce, runnerId: DRIVER_ID });
  assert.equal(opened.code, 0, opened.stderr);
  return { sessionId: opened.json!.sessionId as string, nonce };
}

async function waitFor(check: () => Promise<boolean>, label: string, timeoutMs = 15_000): Promise<void> {
  for (let waited = 0; !(await check()); waited += 50) {
    assert.ok(waited < timeoutMs, `${label} did not happen within ${timeoutMs} ms`);
    await new Promise((wake) => setTimeout(wake, 50));
  }
}

const exists = (path: string) => access(path).then(() => true, () => false);

async function assertNoSuiteProcesses(label: string): Promise<void> {
  await waitFor(async () => (await execFileAsync("/usr/bin/pgrep", ["-f", "suite.mjs (hang|pass|fail|inspect)"]).then((result) => result.stdout.trim(), () => "")) === "", `${label}: suite processes to exit`, 10_000);
}

function mailboxEntries(utm: FakeUtm): Promise<string[]> {
  return readdir(utm.mailbox).then((entries) => entries.sort());
}

// --- Full session --------------------------------------------------------------------------------------------------

test("[simulated UTM] a full session through the host: real driver, UTM adapter, mailbox guest agent; never trusted, nothing left behind", async () => {
  await withFakeUtm({}, async (utm, root) => {
    const fixture = await candidateFixture(root, { "test:app": "inspect" }, { dependencies: true });
    const config = await utm.runnerConfig();
    const factory = isolatedRunnerEnvironment({ runner: { config } });
    const preflight = await factory.preflight!();
    assert.equal(preflight.status, "passed", preflight.reason ?? "");
    assert.equal(preflight.details.trusted, false, "a configuration not loaded from an operator file is never trusted");

    const environment = await factory({ clonePath: fixture.repo, deniedPaths: [], readOnlyPaths: [], timeoutMs: 60_000, candidate: fixture.candidate, dependencies: fixture.dependencies, scripts: FIVE });
    assert.equal(environment.info.real, false);
    const commands: AttestedCommand[] = [];
    const outputs = new Map<string, string>();
    for (const script of FIVE) {
      const result = await environment.run(script, 60_000);
      assert.equal(result.exitCode, 0, `${script}: ${result.stderr}`);
      outputs.set(script, result.stdout);
      commands.push({ script, status: "passed", exitCode: 0, timedOut: false, durationMs: 1, outputSha256: suiteOutputSha256(result.stdout, result.stderr), summary: "ok", reason: null });
    }
    const inspected = JSON.parse(outputs.get("test:app")!.split("\n")[0]!) as { env: string[]; home: string; homeEntries: string[] };
    assert.match(inspected.home, /\/nightwatch\/home$/, "suites run with the disposable guest home");
    assert.equal(inspected.env.some((name) => /NODE_OPTIONS|FAKE_VM|SSH_AUTH_SOCK|AWS_|GITHUB_TOKEN/.test(name)), false, inspected.env.join(","));

    const attestation = await environment.attest!(commands);
    assert.deepEqual(attestation.problems, []);
    assert.equal(attestation.verified, true);
    assert.equal(attestation.real, false, "an untrusted runner's evidence is never real");
    const record = attestation.record as Record<string, any>;
    assert.deepEqual(record.vm, { image: TEMPLATE, toolSha256: await utm.toolSha256(), imageDigest: config.imageDigest, basis: "independent" }, "evidence names the pinned UTM adapter and template");
    assert.deepEqual(verifyIsolatedValidationEvidence(record, FIVE), []);
    const records: ValidationCommandRecord[] = FIVE.map((script) => ({
      script, command: `npm run --silent ${script}`, required: true, requires: [], status: "passed", exitCode: 0, timedOut: false, durationMs: 1,
      stdoutBytes: 0, stderrBytes: 0, outputSha256: "0".repeat(64), summary: "", reason: null, tests: null, refusals: [], simulated: false,
    }));
    assert.equal(overallValidation(records, environment.info, attestation), "simulated", "a simulated UTM can never produce a genuine pass");
    await environment.dispose();

    const calls = await utm.calls();
    assert.deepEqual([...new Set(calls.map((call) => call.command))].sort(), ["clone", "delete", "start", "status", "stop"], "only lifecycle commands; never utmctl exec or file transfer");
    assert.ok(calls.filter((call) => call.command === "clone").every((call) => call.args[0] === TEMPLATE), "only the template is ever cloned");
    assert.ok(calls.filter((call) => call.command === "start").every((call) => call.args.slice(1).join(" ") === "--hide"));
    assert.equal(calls.filter((call) => call.command === "clone").length, 3, "a throwaway VM for each preflight (standalone and per-session), one session VM");
    assert.deepEqual(await mailboxEntries(utm), [".nightwatch-utm-mailbox"], "the mailbox is emptied when the VM is deleted");
    assert.equal(await exists(join(utm.toolState, "lease.json")), false, "the lease is released");
  });
});

// --- Adapter command surface ----------------------------------------------------------------------------------------

test("[simulated UTM] the adapter refuses anything but the driver's exact commands, other images, foreign VM names, and broken pins", async () => {
  await withFakeUtm({}, async (utm) => {
    const name = SESSION_NAME();
    const refused = async (args: string[], pattern: RegExp, label: string) => {
      const answer = await callTool(utm, args);
      assert.equal(answer.code, 2, `${label}: expected a refusal, got ${String(answer.code)} ${answer.stderr}`);
      assert.match(answer.stderr, pattern, label);
    };
    await refused(["shell"], /usage/, "unknown command");
    await refused(["run", name, "--no-graphics", "--net-softnet", "--dir=/:/host"], /never --dir/, "host directory share");
    await refused(["run", name, "--dir", "/Users", "--no-graphics"], /never --dir/, "host directory share, other order");
    await refused(["clone", "macOS", name], /only the configured template/, "the original VM may not be cloned");
    await refused(["clone", TEMPLATE, "my-vm"], /not a NightWatch VM name/, "non-session clone name");
    await refused(["exec", name, "/usr/bin/true"], /exec -i/, "exec without -i");
    await refused(["exec", "-i", name, "/bin/sh", "-c", "id"], /fixed guest commands/, "shell in the guest");
    await refused(["exec", "-i", name, "/usr/bin/tar", "-x", "-f", "-", "-C", "/"], /fixed guest commands/, "tar elsewhere");
    await refused(["exec", "-i", name, ...AGENT_ARGV, "--inspect"], /fixed guest commands/, "agent with extra arguments");
    await refused(["delete", TEMPLATE], /not a NightWatch VM name/, "the template is never deleted");
    await refused(["delete", "macOS"], /not a NightWatch VM name/, "the original VM is never deleted");
    await refused(["stop", "macOS"], /not a NightWatch VM name/, "the original VM is never stopped");
    await refused(["run", name, "--no-graphics", "--net-softnet"], /was not cloned by this tool/, "booting a VM this tool did not clone");

    const callsBefore = (await utm.calls()).length;
    await utm.writeToolConfig({ utmctlSha256: "f".repeat(64) });
    await refused(["stop", name], /utmctl .* does not match its pinned SHA-256/, "a replaced utmctl");
    assert.equal((await utm.calls()).length, callsBefore, "utmctl never ran with a wrong pin");
    await utm.writeToolConfig({ shares: ["/Users"] });
    await refused(["stop", name], /must have exactly/, "unknown configuration field");
    await utm.writeToolConfig({ mailbox: utm.toolState });
    await refused(["stop", name], /must not contain one another|not marked/, "mailbox and state directory confused");
    await utm.writeToolConfig();
    await chmod(utm.mailbox, 0o755);
    await refused(["stop", name], /private \(0700\)/, "a mailbox others can read");
    await chmod(utm.mailbox, 0o700);
    await rm(join(utm.mailbox, ".nightwatch-utm-mailbox"));
    await refused(["stop", name], /not marked as a dedicated NightWatch mailbox/, "an unmarked mailbox");
    await writeFile(join(utm.mailbox, ".nightwatch-utm-mailbox"), "");
    await chmod(utm.toolConfigPath, 0o666);
    await refused(["stop", name], /writable by other users/, "a configuration others can change");
    await chmod(utm.toolConfigPath, 0o600);

    const missingStop = await callTool(utm, ["stop", name]);
    assert.equal(missingStop.code, 1);
    assert.match(missingStop.stderr, /does not exist/, "the driver tolerates stopping a VM that is already gone");
    const missingDelete = await callTool(utm, ["delete", name]);
    assert.equal(missingDelete.code, 1);
    assert.match(missingDelete.stderr, /does not exist/);
    assert.equal((await utm.calls()).some((call) => ["clone", "start", "delete"].includes(call.command)), false, "nothing was created, started, or deleted");
  });
});

// --- UTM configuration hardening ------------------------------------------------------------------------------------

test("[unit] the UTM configuration parser and hardening rules, including the shape of an unhardened VM like the original", async () => {
  const tool = (await import(pathToFileURL(UTM_TOOL_PATH).href)) as { parsePlist(xml: string): unknown; hardeningProblems(config: unknown, arch?: string): string[] };
  const root = await mkdtemp(join(await shortTempRoot(), "nwp-"));
  try {
    const file = join(root, "config.plist");
    await writeFile(file, toPlistXml(hardenedTemplateConfig()));
    const converted = (await execFileAsync("/usr/bin/plutil", ["-convert", "xml1", "-o", "-", "--", file])).stdout;
    const parsed = tool.parsePlist(converted) as Record<string, any>;
    assert.deepEqual(parsed, JSON.parse(JSON.stringify(hardenedTemplateConfig())), "plutil's XML round-trips through the parser");
    assert.deepEqual(tool.hardeningProblems(parsed), []);
    assert.throws(() => tool.parsePlist("<plist version=\"1.0\"><dict><key>a</key>"), /malformed/);
    assert.throws(() => tool.parsePlist("<plist version=\"1.0\"><dict><key>a</key><string>1</string><key>a</key><string>2</string></dict></plist>"), /duplicate key/);

    // The original macOS VM's shape (values illustrative): NAT networking, audio in/out, clipboard, no shared directory.
    const original = hardenedTemplateConfig({
      Network: [{ MacAddress: "02:00:00:00:00:01", Mode: "Shared" }],
      Virtualization: { Audio: true, AudioInput: true, Balloon: true, ClipboardSharing: true, Entropy: true, Keyboard: "Mac", Pointer: "Trackpad" },
    });
    delete (original as Record<string, PlistValue>).SharedDirectory;
    const problems = tool.hardeningProblems(JSON.parse(JSON.stringify(original)));
    for (const pattern of [/1 network device/, /no shared directories/, /^Audio must be off/, /AudioInput must be off/, /ClipboardSharing must be off/]) {
      assert.ok(problems.some((problem) => pattern.test(problem)), `${String(pattern)} in ${problems.join("; ")}`);
    }
    assert.ok(tool.hardeningProblems(parsed, "x64").some((problem) => /architecture/.test(problem)), "a guest of another architecture");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("[simulated UTM] an unhardened template or clone is never booted: network, shares, audio input, clipboard, drives, unknown keys", async () => {
  await withFakeUtm({}, async (utm) => {
    const cases: [string, Record<string, PlistValue>, RegExp][] = [
      ["NAT network", { Network: [{ MacAddress: "02:00:00:00:00:01", Mode: "Shared" }] }, /1 network device\(s\); it must have none/],
      ["bridged network", { Network: [{ MacAddress: "02:00:00:00:00:01", Mode: "Bridged" }] }, /network device/],
      ["no share", { SharedDirectory: [] }, /0 shared directories; it must have exactly one/],
      ["two shares", { SharedDirectory: [{ Bookmark: { data: "AAAA" }, ReadOnly: false }, { Bookmark: { data: "BBBB" }, ReadOnly: true }] }, /2 shared directories/],
      ["read-only mailbox", { SharedDirectory: [{ Bookmark: { data: "AAAA" }, ReadOnly: true }] }, /must be read-write/],
      ["microphone", { Virtualization: { Audio: false, AudioInput: true, Balloon: true, ClipboardSharing: false, Entropy: true, Keyboard: "Mac", Pointer: "Trackpad" } }, /AudioInput must be off/],
      ["clipboard", { Virtualization: { Audio: false, AudioInput: false, Balloon: true, ClipboardSharing: true, Entropy: true, Keyboard: "Mac", Pointer: "Trackpad" } }, /ClipboardSharing must be off/],
      ["QEMU backend", { Backend: "QEMU" }, /not Apple Virtualization/],
      ["serial port", { Serial: [{ Mode: "Ptty" }] }, /serial ports/],
      ["second drive", { Drive: [{ Identifier: "A", ImageName: "A.img", Nvme: false, ReadOnly: false }, { Identifier: "B", ImageName: "B.img", Nvme: false, ReadOnly: true }] }, /2 drives/],
      ["drive outside the bundle", { Drive: [{ Identifier: "A", ImageName: "../../../host.img", Nvme: false, ReadOnly: false }] }, /plain disk image inside the VM bundle/],
      ["unknown key", { USB: [] }, /unreviewed configuration keys: USB/],
      ["other version", { ConfigurationVersion: 5 }, /not the reviewed version 4/],
    ];
    for (const [label, overrides, pattern] of cases) {
      await utm.writeTemplateConfig(hardenedTemplateConfig(overrides));
      const answer = await callTool(utm, ["clone", TEMPLATE, SESSION_NAME()]);
      assert.equal(answer.code, 3, `${label}: ${answer.stderr}`);
      assert.match(answer.stderr, pattern, label);
    }
    assert.equal((await utm.calls()).some((call) => call.command === "clone"), false, "no unhardened template was ever cloned");

    await utm.writeTemplateConfig(hardenedTemplateConfig());
    await utm.configure({ cloneConfig: toPlistXml(hardenedTemplateConfig({ Network: [{ MacAddress: "02:00:00:00:00:01", Mode: "Shared" }] })) });
    const tampered = await callTool(utm, ["clone", TEMPLATE, SESSION_NAME()]);
    assert.equal(tampered.code, 3, tampered.stderr);
    assert.match(tampered.stderr, /is not hardened: .*network device/);
    assert.deepEqual(await utm.vms(), [], "a clone that fails verification is deleted at once");
    await utm.configure({ cloneConfig: toPlistXml(hardenedTemplateConfig({ SharedDirectory: [{ Bookmark: { data: "T1RIRVI=" }, ReadOnly: false }] })) });
    const otherShare = await callTool(utm, ["clone", TEMPLATE, SESSION_NAME()]);
    assert.equal(otherShare.code, 3, otherShare.stderr);
    assert.match(otherShare.stderr, /does not share the template's mailbox/);
    assert.deepEqual(await utm.vms(), []);
    assert.equal((await utm.calls()).some((call) => call.command === "start"), false, "nothing was booted");
  });
});

test("[simulated UTM] one NightWatch VM at a time; stale leases are reclaimed; only the template's own clones are deleted; a deleted VM never answers", async () => {
  await withFakeUtm({}, async (utm) => {
    const [a, b, c] = [SESSION_NAME(), SESSION_NAME(), SESSION_NAME()];
    assert.equal((await callTool(utm, ["clone", TEMPLATE, a])).code, 0);
    const second = await callTool(utm, ["clone", TEMPLATE, b]);
    assert.equal(second.code, 2, second.stderr);
    assert.match(second.stderr, /another NightWatch VM .* exists; only one may run at a time/);
    assert.equal((await callTool(utm, ["delete", a])).code, 0);
    assert.equal((await callTool(utm, ["clone", TEMPLATE, b])).code, 0, "the lease is released by delete");

    await rm(join(utm.documents, `${b}.utm`), { recursive: true });
    assert.equal((await callTool(utm, ["clone", TEMPLATE, c])).code, 0, "a lease naming a vanished VM is reclaimed");

    const foreign = SESSION_NAME();
    await mkdir(join(utm.documents, `${foreign}.utm`));
    await writeFile(join(utm.documents, `${foreign}.utm`, "config.plist"), toPlistXml(hardenedTemplateConfig({ SharedDirectory: [{ Bookmark: { data: "Rk9SRUlHTg==" }, ReadOnly: false }] })));
    const notOurs = await callTool(utm, ["delete", foreign]);
    assert.equal(notOurs.code, 3, notOurs.stderr);
    assert.match(notOurs.stderr, /does not share the template's mailbox/);
    assert.ok(await exists(join(utm.documents, `${foreign}.utm`)), "a VM that is not a clone of the template is left alone");
    await rm(join(utm.documents, `${foreign}.utm`), { recursive: true });

    assert.equal((await callTool(utm, ["delete", c])).code, 0);
    const afterDelete = await callTool(utm, ["exec", "-i", c, "/usr/bin/true"]);
    assert.equal(afterDelete.code, 1, afterDelete.stderr);
    assert.match(afterDelete.stderr, /is not running/, "the driver's post-delete check sees a dead VM");
  });
});

// --- Mailbox safety, host side (the test plays a hostile guest) -----------------------------------------------------

interface GuestRequest {
  readonly id: string;
  readonly argv: string[];
  readonly stdin: Buffer;
}

async function leaseToken(utm: FakeUtm): Promise<string> {
  return (JSON.parse(await readFile(join(utm.mailbox, "lease.json"), "utf8")) as { token: string }).token;
}

async function writeHello(utm: FakeUtm, hello: Record<string, unknown>): Promise<void> {
  const temporary = join(utm.mailbox, `.hello.${randomBytes(4).toString("hex")}`);
  await writeFile(temporary, JSON.stringify(hello));
  await rename(temporary, join(utm.mailbox, "hello.json"));
}

async function nextRequest(utm: FakeUtm): Promise<GuestRequest> {
  let found: string | undefined;
  await waitFor(async () => {
    found = (await readdir(utm.mailbox)).find((entry) => /^req-[0-9a-f]{32}$/.test(entry));
    return found !== undefined;
  }, "a request");
  const directory = join(utm.mailbox, found!);
  const request = JSON.parse(await readFile(join(directory, "request.json"), "utf8")) as { id: string; argv: string[]; stdinBytes: number; stdinSha256: string };
  const stdin = await readFile(join(directory, "stdin"));
  assert.equal(stdin.length, request.stdinBytes);
  assert.equal(sha256(stdin), request.stdinSha256);
  await rm(directory, { recursive: true });
  return { id: request.id, argv: request.argv, stdin };
}

interface Response {
  readonly result?: Record<string, unknown>;
  readonly stdout?: string | Buffer;
  readonly stderr?: string | Buffer;
  /** Arranges the response directory before it is published (for hostile layouts). */
  readonly arrange?: (directory: string) => Promise<void>;
  /** Publishes something else under `res-<id>` instead of the prepared directory. */
  readonly publishAs?: (target: string, prepared: string) => Promise<void>;
}

async function respond(utm: FakeUtm, id: string, bootId: string, response: Response): Promise<void> {
  const stdout = Buffer.from(response.stdout ?? "");
  const stderr = Buffer.from(response.stderr ?? "");
  const prepared = join(utm.root, `prepared-${id}`);
  await mkdir(prepared);
  await writeFile(join(prepared, "stdout"), stdout);
  await writeFile(join(prepared, "stderr"), stderr);
  const result = {
    protocol: PROTOCOL, id, bootId, status: "exited", exitCode: 0, signal: null,
    stdoutBytes: stdout.length, stdoutSha256: sha256(stdout), stderrBytes: stderr.length, stderrSha256: sha256(stderr), cleanup: "clean", reason: null,
    ...response.result,
  };
  await writeFile(join(prepared, "result.json"), JSON.stringify(result));
  await response.arrange?.(prepared);
  const target = join(utm.mailbox, `res-${id}`);
  if (response.publishAs) await response.publishAs(target, prepared);
  else await rename(prepared, target);
}

test("[simulated UTM] the host treats the mailbox as hostile: forged, mismatched, linked, FIFO, oversized, or stale responses are refused; exit codes pass through; cancel and VM loss are reported", async () => {
  await withFakeUtm({ guest: "manual" }, async (utm) => {
    const name = SESSION_NAME();
    assert.equal((await callTool(utm, ["clone", TEMPLATE, name])).code, 0);
    const run = startRun(utm, name);
    await waitFor(async () => (await readFile(join(utm.documents, `${name}.utm`, ".state"), "utf8").catch(() => "")) === "started", "boot");
    const token = await leaseToken(utm);
    const bootId = randomBytes(16).toString("hex");
    const hello = (overrides: Record<string, unknown> = {}) => writeHello(utm, { protocol: PROTOCOL, token, bootId, pid: 1, isolation: { ok: true, problems: [] }, ...overrides });
    const exec = (argv: string[] = ["/usr/bin/true"], input = "", killAfterMs?: number) => callTool(utm, ["exec", "-i", name, ...argv], { input, ...(killAfterMs === undefined ? {} : { killAfterMs }) });

    const notReady = await exec();
    assert.equal(notReady.code, 1);
    assert.match(notReady.stderr, /guest agent of .* is not ready/, "no heartbeat yet");
    await hello({ token: "0".repeat(32) });
    assert.match((await exec()).stderr, /not ready/, "a heartbeat from another boot's lease");
    await hello({ isolation: { ok: false, problems: ["the shared directory must be mounted once, at /private/var/nightwatch-agent/mailbox; found: /Volumes/My Shared Files"] } });
    const unsafe = await exec();
    assert.equal(unsafe.code, 3, unsafe.stderr);
    assert.match(unsafe.stderr, /reports an unsafe guest: .*My Shared Files/);
    assert.equal((await mailboxEntries(utm)).some((entry) => entry.startsWith("req-")), false, "nothing is sent to an unsafe guest");
    await hello();

    const answered = async (response: (request: GuestRequest) => Response, argv?: string[], input?: string) => {
      const pending = exec(argv, input);
      const request = await nextRequest(utm);
      await respond(utm, request.id, bootId, response(request));
      return { answer: await pending, request };
    };

    const good = await answered(() => ({ result: { exitCode: 7 }, stdout: "guest out", stderr: "guest err\n" }), AGENT_ARGV, "console.log('agent source')");
    assert.deepEqual(good.request.argv, AGENT_ARGV);
    assert.equal(good.request.stdin.toString("utf8"), "console.log('agent source')", "stdin is delivered intact");
    assert.deepEqual([good.answer.code, good.answer.stdout.toString("utf8")], [7, "guest out"], "the guest's exit code and stdout pass through");
    assert.match(good.answer.stderr, /guest err/);
    assert.equal((await answered(() => ({ result: { exitCode: 3 } }))).answer.code, 3, "exit 3 (the driver's guest agent refusing) passes through unchanged");

    const secret = join(utm.root, "host-secret.json");
    await writeFile(secret, JSON.stringify({ canary: "HOST-SECRET-CANARY" }));
    const outside = join(utm.root, "outside");
    const cases: [string, (request: GuestRequest) => Response, number, RegExp][] = [
      ["stdout differs from its hash", () => ({ result: { stdoutSha256: "0".repeat(64) }, stdout: "x" }), 255, /stdout does not match/],
      ["result from another boot", () => ({ result: { bootId: "1".repeat(32) } }), 255, /from another boot/],
      ["result for another request", () => ({ result: { id: "2".repeat(32) } }), 255, /for another request/],
      ["extra result field", () => ({ result: { command: "/bin/sh" } }), 255, /does not have exactly/],
      ["guest refused", () => ({ result: { status: "refused", exitCode: null, reason: "not allowed" } }), 3, /refused the command: not allowed/],
      ["processes survived", () => ({ result: { cleanup: "failed", reason: "processes survived SIGKILL" } }), 255, /survived the command/],
      ["killed by a signal", () => ({ result: { status: "signaled", exitCode: null, signal: "SIGKILL" } }), 255, /ended signaled \(SIGKILL\)/],
      ["oversized stderr", () => ({ stderr: Buffer.alloc(1024 * 1024 + 1, 65) }), 255, /exceeds/],
      [
        "result.json is a link to a host file",
        () => ({ arrange: async (directory) => { await rm(join(directory, "result.json")); await symlink(secret, join(directory, "result.json")); } }),
        255,
        /symbolic link/,
      ],
      [
        "stdout is a FIFO",
        () => ({ arrange: async (directory) => { await rm(join(directory, "stdout")); await execFileAsync("/usr/bin/mkfifo", [join(directory, "stdout")]); } }),
        255,
        /not a regular file/,
      ],
      [
        "the response directory is a link elsewhere on the host",
        () => ({ publishAs: async (target, prepared) => { await rename(prepared, outside); await symlink(outside, target); } }),
        255,
        /not a directory/,
      ],
    ];
    for (const [label, response, code, pattern] of cases) {
      const { answer } = await answered(response);
      assert.equal(answer.code, code, `${label}: ${answer.stderr}`);
      assert.match(answer.stderr, pattern, label);
      assert.equal(answer.stdout.toString("utf8").includes("HOST-SECRET-CANARY"), false, `${label}: no host file content leaks`);
    }
    assert.ok(await exists(secret), "the linked host file was not touched");
    assert.ok(await exists(join(outside, "result.json")), "the linked host directory was not followed or removed");
    assert.deepEqual((await mailboxEntries(utm)).filter((entry) => /^(req|res)-/.test(entry)), [], "every exchange was cleaned up");
    assert.deepEqual(await readdir(join(utm.toolState, "inbox")), []);

    const cancelled = exec(AGENT_ARGV, "", 1500);
    const pendingCancel = await nextRequest(utm);
    const interrupted = await cancelled;
    assert.equal(interrupted.code, 143);
    assert.ok(await exists(join(utm.mailbox, `cancel-${pendingCancel.id}`)), "an interrupted exec asks the guest to stop the command");

    const lost = exec(AGENT_ARGV);
    await nextRequest(utm);
    await execFileAsync(utm.utmctl, ["stop", name, "--force"], { env: HOST_TOOL_ENV });
    const lostAnswer = await lost;
    assert.equal(lostAnswer.code, 255, lostAnswer.stderr);
    assert.match(lostAnswer.stderr, /stopped while running a command|stopped answering/);
    assert.equal(await run.exited, 0, "the adapter's run ends when the VM stops");
    assert.equal((await callTool(utm, ["delete", name])).code, 0);
  });
});

// --- Guest agent (the test plays the host) --------------------------------------------------------------------------

interface GuestAgent {
  readonly child: ChildProcess;
  readonly bootId: () => Promise<string>;
  request(argv: string[], stdin?: string | Buffer, options?: { readonly edit?: (request: Record<string, unknown>) => void; readonly arrange?: (directory: string) => Promise<void> }): Promise<{ id: string; result: Record<string, any>; stdout: Buffer }>;
  stop(): Promise<void>;
}

async function startGuestAgent(utm: FakeUtm, isolation: Record<string, unknown> = {}): Promise<GuestAgent> {
  const child = spawn(process.execPath, [join(utm.root, "guest-entry.mjs"), utm.mailbox, join(utm.root, "direct-guest"), JSON.stringify(isolation), join(utm.root, "preload.cjs")], { stdio: ["ignore", "ignore", "pipe"] });
  const helloPath = join(utm.mailbox, "hello.json");
  const bootId = async () => {
    await waitFor(() => exists(helloPath), "the guest heartbeat");
    return (JSON.parse(await readFile(helloPath, "utf8")) as { bootId: string }).bootId;
  };
  const request: GuestAgent["request"] = async (argv, stdin = "", options = {}) => {
    const id = randomBytes(16).toString("hex");
    const body = Buffer.from(stdin);
    const staging = join(utm.root, `staging-${id}`);
    await mkdir(staging);
    await writeFile(join(staging, "stdin"), body);
    const record: Record<string, unknown> = { protocol: PROTOCOL, id, argv, stdinBytes: body.length, stdinSha256: sha256(body) };
    options.edit?.(record);
    await writeFile(join(staging, "request.json"), JSON.stringify(record));
    await options.arrange?.(staging);
    await rename(staging, join(utm.mailbox, `req-${id}`));
    const response = join(utm.mailbox, `res-${id}`);
    await waitFor(() => exists(join(response, "result.json")), `the guest's answer to ${argv[0]}`, 20_000);
    const result = JSON.parse(await readFile(join(response, "result.json"), "utf8")) as Record<string, any>;
    const stdout = await readFile(join(response, "stdout"));
    await rm(response, { recursive: true });
    await rm(join(utm.mailbox, `req-${id}`), { recursive: true, force: true });
    return { id, result, stdout };
  };
  return {
    child,
    bootId,
    request,
    stop: async () => {
      child.kill("SIGTERM");
      await new Promise((done) => (child.exitCode !== null ? done(null) : child.once("close", done)));
    },
  };
}

async function writeLease(utm: FakeUtm, token: string): Promise<void> {
  const temporary = join(utm.root, `lease-${randomBytes(4).toString("hex")}`);
  await writeFile(temporary, JSON.stringify({ protocol: PROTOCOL, token, vmName: SESSION_NAME() }));
  await rename(temporary, join(utm.mailbox, "lease.json"));
}

test("[guest agent] only the three fixed commands run, stdin must match its hash, links and FIFOs are refused, exit codes and output come back, cancel and overflow stop the command", async () => {
  await withFakeUtm({}, async (utm, root) => {
    const agent = await startGuestAgent(utm);
    try {
      const early = join(utm.mailbox, `req-${"a".repeat(32)}`);
      await mkdir(early);
      await writeFile(join(early, "stdin"), "");
      await writeFile(join(early, "request.json"), JSON.stringify({ protocol: PROTOCOL, id: "a".repeat(32), argv: ["/usr/bin/true"], stdinBytes: 0, stdinSha256: sha256("") }));
      await new Promise((wake) => setTimeout(wake, 800));
      assert.equal(await exists(join(utm.mailbox, `res-${"a".repeat(32)}`)), false, "nothing runs before the host's lease binds the guest");
      assert.equal(await exists(join(utm.mailbox, "hello.json")), false, "no heartbeat before the lease");
      await rm(early, { recursive: true });

      await writeLease(utm, "c".repeat(32));
      const bootId = await agent.bootId();
      const hello = JSON.parse(await readFile(join(utm.mailbox, "hello.json"), "utf8")) as Record<string, any>;
      assert.deepEqual([hello.protocol, hello.token, hello.isolation], [PROTOCOL, "c".repeat(32), { ok: true, problems: [] }]);

      const ok = await agent.request(["/usr/bin/true"]);
      assert.deepEqual([ok.result.status, ok.result.exitCode, ok.result.cleanup, ok.result.bootId, ok.result.id], ["exited", 0, "clean", bootId, ok.id]);

      const refusals: [string, string[], Parameters<GuestAgent["request"]>[2], RegExp][] = [
        ["a shell", ["/bin/sh", "-c", "echo hi"], {}, /fixed guest commands/],
        ["tar elsewhere", ["/usr/bin/tar", "-x", "-f", "-", "-C", "/"], {}, /fixed guest commands/],
        ["an extra field", ["/usr/bin/true"], { edit: (request) => (request.env = { NODE_OPTIONS: "--inspect" }) }, /must have exactly/],
        ["a stdin hash mismatch", ["/usr/bin/true"], { edit: (request) => (request.stdinSha256 = "0".repeat(64)) }, /stdin does not match/],
        ["a stdin length mismatch", ["/usr/bin/true"], { edit: (request) => (request.stdinBytes = 99) }, /stdin does not match/],
        [
          "request.json as a link",
          ["/usr/bin/true"],
          { arrange: async (directory) => { await rename(join(directory, "request.json"), join(root, "real-request.json")); await symlink(join(root, "real-request.json"), join(directory, "request.json")); } },
          /cannot be opened safely/,
        ],
        ["stdin as a FIFO", ["/usr/bin/true"], { arrange: async (directory) => { await rm(join(directory, "stdin")); await execFileAsync("/usr/bin/mkfifo", [join(directory, "stdin")]); } }, /not a regular file/],
      ];
      for (const [label, argv, options, pattern] of refusals) {
        const { result } = await agent.request(argv, "", options);
        assert.equal(result.status, "refused", label);
        assert.match(String(result.reason), pattern, label);
      }

      const seven = await agent.request(AGENT_ARGV, "process.stdout.write('seven'); process.exit(7);");
      assert.deepEqual([seven.result.status, seven.result.exitCode, seven.stdout.toString("utf8")], ["exited", 7, "seven"]);
      assert.equal(seven.result.stdoutSha256, sha256("seven"));

      const pidFile = join(root, "hang.pid");
      const hanging = agent.request(AGENT_ARGV, `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`);
      await waitFor(() => exists(pidFile), "the hanging command to start");
      const pid = Number(await readFile(pidFile, "utf8"));
      const pending = (await readdir(utm.mailbox)).find((entry) => entry.startsWith("req-"))!;
      await writeFile(join(utm.mailbox, `cancel-${pending.slice(4)}`), "");
      const cancelled = await hanging;
      assert.equal(cancelled.result.status, "cancelled");
      assert.throws(() => process.kill(pid, 0), /ESRCH/, "the cancelled command is gone");
      await rm(join(utm.mailbox, `cancel-${pending.slice(4)}`), { force: true });

      const flood = await agent.request(AGENT_ARGV, "process.stdout.write(Buffer.alloc(65 * 1024 * 1024, 120)); setInterval(() => {}, 1000);");
      assert.equal(flood.result.status, "overflow");
      assert.equal(flood.result.stdoutBytes, 64 * 1024 * 1024, "stdout is capped");

      await writeLease(utm, "d".repeat(32));
      await waitFor(async () => (JSON.parse(await readFile(join(utm.mailbox, "hello.json"), "utf8")) as { isolation: { ok: boolean } }).isolation.ok === false, "the guest to notice the changed lease");
      const afterChange = await agent.request(["/usr/bin/true"]);
      assert.equal(afterChange.result.status, "refused");
      assert.match(String(afterChange.result.reason), /lease changed/, "a guest never serves a second lease in one boot");
    } finally {
      await agent.stop();
    }
  });
});

test("[guest agent] it creates the driver's private tree for the runner user at boot, and refuses every request while that tree is unsafe", async () => {
  await withFakeUtm({}, async (utm) => {
    const agent = await startGuestAgent(utm, { rootState: "acl-deny" });
    try {
      await writeLease(utm, "e".repeat(32));
      await agent.bootId();
      const info = await lstat(join(utm.root, "direct-guest", "nightwatch"));
      assert.deepEqual([info.isDirectory(), info.mode & 0o777, info.uid], [true, 0o700, process.getuid!()], "a private directory, owned by the user commands run as");
      assert.equal((await agent.request(["/usr/bin/true"])).result.status, "exited");
    } finally {
      await agent.stop();
    }
  });
  const unsafe: [NonNullable<FakeGuestSettings["rootState"]>, RegExp][] = [
    ["dirty", /nightwatch is not empty, so this VM is not a fresh clone/],
    ["shared", /nightwatch must be a directory owned by uid \d+ with mode 0700/],
    ["symlink", /nightwatch must be a directory owned by uid \d+ with mode 0700/],
    ["writable-parent", /direct-guest must be a directory only root can write/],
    ["acl-root", /nightwatch has an ACL that lets others change it \(0: group:everyone allow add_file,add_subdirectory,delete_child\)/],
    ["acl-parent", /direct-guest has an ACL that lets others change it/],
  ];
  for (const [rootState, pattern] of unsafe) {
    await withFakeUtm({}, async (utm) => {
      const agent = await startGuestAgent(utm, { rootState });
      try {
        await writeLease(utm, "f".repeat(32));
        await agent.bootId();
        const hello = JSON.parse(await readFile(join(utm.mailbox, "hello.json"), "utf8")) as { isolation: { ok: boolean; problems: string[] } };
        assert.equal(hello.isolation.ok, false, rootState);
        assert.match(hello.isolation.problems.join("; "), pattern, rootState);
        const { result } = await agent.request(["/usr/bin/true"]);
        assert.equal(result.status, "refused", rootState);
        assert.match(String(result.reason), /the guest is unsafe/, rootState);
      } finally {
        await agent.stop();
      }
    });
  }
});

test("[guest agent] the command line has no test hooks: it insists on root, a runner user, and a VirtioFS tag", async () => {
  const run = (args: string[]) => execFileAsync(process.execPath, [GUEST_AGENT_PATH, ...args]).then(() => ({ code: 0, stderr: "" }), (error: { code: number; stderr: string }) => ({ code: error.code, stderr: error.stderr }));
  const usage = await run(["--simulated-for-tests", "true"]);
  assert.equal(usage.code, 1);
  assert.match(usage.stderr, /usage/);
  const partial = await run(["--mailbox", "/private/var/nightwatch-agent/mailbox"]);
  assert.match(partial.stderr, /usage/);
  const notRoot = await run(["--mailbox", "/private/var/nightwatch-agent/mailbox", "--run-as", "nobody", "--virtiofs-tag", "com.apple.virtio-fs.automount"]);
  assert.equal(notRoot.code, 1);
  assert.match(notRoot.stderr, /must run as root/);
  const source = await readFile(GUEST_AGENT_PATH, "utf8");
  assert.doesNotMatch(source.slice(source.indexOf("async function main")), /simulatedForTests/, "the command line never enables the simulated mode");
});

// --- Driver over UTM: failures --------------------------------------------------------------------------------------

test("[simulated UTM] through the driver: isolation failures block open, a lost VM interrupts a suite, an interrupted driver cancels the guest command, and cleanup failures are loud", async () => {
  await withFakeUtm({}, async (utm, root) => {
    const fixture = await candidateFixture(root, { "test:app": "hang", "test:approvals": "hang" });
    const config = await utm.runnerConfig();

    await utm.configure({ isolation: { network: "open" } });
    const escaped = await callDriver(config, "open", { nonce: randomBytes(16).toString("hex"), runnerId: DRIVER_ID });
    assert.equal(escaped.code, 3, escaped.stderr);
    assert.match(escaped.stderr, /the guest reached external hosts/);
    await utm.configure({ isolation: { hostFiles: "exposed" } });
    assert.match((await callDriver(config, "open", { nonce: randomBytes(16).toString("hex"), runnerId: DRIVER_ID })).stderr, /host paths are visible in the guest/);
    await utm.configure({ bootFails: true });
    const noBoot = await callDriver(config, "open", { nonce: randomBytes(16).toString("hex"), runnerId: DRIVER_ID });
    assert.equal(noBoot.code, 3, noBoot.stderr);
    assert.match(noBoot.stderr, /stopped while booting/);
    assert.deepEqual(await utm.vms(), [], "every blocked open removed its VM");
    await utm.configure({});

    const session = await openSession(config);
    assert.equal((await callDriver(config, "receive", { sessionId: session.sessionId, bundle: await stageBundle(fixture, session.nonce) })).code, 0);
    const running = callDriver(config, "run", { sessionId: session.sessionId, script: "test:app", timeoutMs: 30_000 });
    await waitFor(async () => (await execFileAsync("/usr/bin/pgrep", ["-f", "suite.mjs hang"]).then((result) => result.stdout.trim(), () => "")) !== "", "the suite to start");
    const vmName = (await utm.vms())[0]!;
    await execFileAsync(utm.utmctl, ["stop", vmName, "--force"], { env: HOST_TOOL_ENV });
    const lost = await running;
    assert.equal(lost.code, 0, lost.stderr);
    assert.equal(lost.json!.interrupted, true, "a VM that stops mid-suite is an interruption, not a result");
    await assertNoSuiteProcesses("after the VM stopped");
    assert.equal((await callDriver(config, "destroy", { sessionId: session.sessionId })).code, 0);

    const second = await openSession(config);
    assert.equal((await callDriver(config, "receive", { sessionId: second.sessionId, bundle: await stageBundle(fixture, second.nonce) })).code, 0);
    const killed = await callDriver(config, "run", { sessionId: second.sessionId, script: "test:approvals", timeoutMs: 30_000 }, { killAfterMs: 6000 });
    assert.equal(killed.code, 130, killed.stderr);
    assert.match(killed.stderr, /interrupted by SIGTERM; cleaned up/);
    await assertNoSuiteProcesses("after the driver was interrupted");
    assert.deepEqual(await utm.vms(), [], "the interrupted driver tore its VM down");
    assert.equal((await callDriver(config, "destroy", { sessionId: second.sessionId })).code, 0);

    const third = await openSession(config);
    await utm.configure({ deleteFails: true });
    const stuck = await callDriver(config, "destroy", { sessionId: third.sessionId });
    assert.equal(stuck.code, 1, stuck.stderr);
    assert.match(stuck.stderr, /could not clean up VM .*delete failed \(simulated\)/);
    await utm.configure({});
    assert.equal((await callDriver(config, "destroy", { sessionId: third.sessionId })).code, 0);
    assert.equal(await lstat(join(utm.toolState, "lease.json")).then(() => true, () => false), false);
  });
});

test("the fake utmctl and guest entry are labelled test doubles", async () => {
  const support = await readFile(new URL("./utm-adapter.test-support.ts", import.meta.url), "utf8");
  assert.equal(support.match(/TEST DOUBLE ONLY/g)?.length, 3);
  const utm = await createFakeUtm();
  try {
    assert.match(await readFile(utm.utmctl, "utf8"), /TEST DOUBLE ONLY/);
    assert.match(await readFile(join(utm.root, "guest-entry.mjs"), "utf8"), /TEST DOUBLE ONLY/);
  } finally {
    await utm.cleanup();
  }
});
