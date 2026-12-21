import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { appendFile, chmod, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import {
  FAKE_RUNNER_IDENTITY,
  fakeRunner,
} from "./isolated-runner.test-support.js";
import {
  RUNNER_CONFIG_SCHEMA,
  RUNNER_CONTRACT,
  RUNNER_REQUIREMENT,
  commandRunnerDriver,
  discoverTrustedRunner,
  isolatedRunnerEnvironment,
  preflightRunner,
  type TrustedRunnerConfig,
} from "./isolated-runner.js";
import { REQUIRED_VALIDATION_SCRIPTS, overallValidation, type ValidationCommandRecord } from "./patch-validation.js";
import { VALIDATION_CAPABILITIES, shortTempRoot, type ValidationAttestation, type ValidationEnvironmentInfo } from "./validation-environment.js";

installNetworkGuard();

const PREFIX = "nightwatch-stage5-runner-";

async function withRoot(run: (root: string) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(await realpath(tmpdir()), PREFIX));
  try {
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

/** A fake runner program for the command protocol. It answers `describe` only and never runs anything. */
function fakeProgram(capabilities: Record<string, boolean>): string {
  const declaration = {
    contract: RUNNER_CONTRACT,
    identity: FAKE_RUNNER_IDENTITY,
    platform: { os: "darwin", osVersion: "15.0", arch: process.arch },
    capabilities,
  };
  return [
    `#!${process.execPath}`,
    "// TEST DOUBLE: fake isolated-runner program.",
    'const op = process.argv[2];',
    'let input = ""; process.stdin.on("data", (chunk) => (input += chunk));',
    "process.stdin.on(\"end\", () => {",
    "  const request = JSON.parse(input);",
    `  if (request.contract !== ${JSON.stringify(RUNNER_CONTRACT)}) { process.stderr.write("wrong contract"); process.exit(2); }`,
    `  if (op === "describe") { process.stdout.write(${JSON.stringify(JSON.stringify(declaration))}); return; }`,
    '  process.stderr.write(`unsupported op ${op}`); process.exit(3);',
    "});",
    "",
  ].join("\n");
}

async function writeProgram(root: string, capabilities: Record<string, boolean>): Promise<{ path: string; sha256: string }> {
  const path = join(root, "fake-runner.mjs");
  const body = fakeProgram(capabilities);
  await writeFile(path, body, { mode: 0o700 });
  await chmod(path, 0o700);
  return { path, sha256: createHash("sha256").update(body).digest("hex") };
}

function configBody(program: { path: string; sha256: string }, overrides: Record<string, unknown> = {}): string {
  return `${JSON.stringify({
    schema: RUNNER_CONFIG_SCHEMA,
    ...FAKE_RUNNER_IDENTITY,
    command: program.path,
    commandSha256: program.sha256,
    hostWitnessAddress: "127.0.0.1",
    ...overrides,
  })}\n`;
}

const ALL_DECLARED = Object.fromEntries(
  [...VALIDATION_CAPABILITIES, "network-isolation", "filesystem-isolation", "no-host-credentials"].map((capability) => [capability, true]),
);

test("[real discovery] a missing, relative, symlinked, loosely-permissioned, malformed, or re-hashed runner configuration means no runner", async () => {
  await withRoot(async (root) => {
    const missing = await discoverTrustedRunner(join(root, "isolated-runner.json"));
    assert.ok("unavailable" in missing);
    assert.match(missing.unavailable, /No isolated runner is configured/);
    assert.ok(missing.unavailable.includes(RUNNER_REQUIREMENT));

    const relative = await discoverTrustedRunner("isolated-runner.json");
    assert.ok("unavailable" in relative && /absolute/.test(relative.unavailable));

    const program = await writeProgram(root, ALL_DECLARED);
    const good = join(root, "good.json");
    await writeFile(good, configBody(program), { mode: 0o600 });
    const found = await discoverTrustedRunner(good);
    assert.ok("config" in found, JSON.stringify(found));
    assert.equal(found.config.id, FAKE_RUNNER_IDENTITY.id);
    assert.ok(Object.isFrozen(found.config));

    const refused = async (name: string, body: string, pattern: RegExp, mode = 0o600) => {
      const path = join(root, name);
      await writeFile(path, body, { mode });
      await chmod(path, mode);
      const result = await discoverTrustedRunner(path);
      assert.ok("unavailable" in result, `${name} was accepted`);
      assert.match(result.unavailable, pattern, name);
    };
    await refused("writable.json", configBody(program), /writable by other users/, 0o666);
    await refused("kind.json", configBody(program, { kind: "container" }), /kind/);
    await refused("extra.json", configBody(program, { shell: "/bin/sh -c anything" }), /unknown fields: shell/);
    await refused("witness.json", configBody(program, { hostWitnessAddress: "localhost" }), /hostWitnessAddress/);
    await refused("relative-command.json", configBody({ ...program, path: "fake-runner.mjs" }), /command must be an absolute path/);
    await refused("hash.json", configBody({ ...program, sha256: "f".repeat(64) }), /pinned SHA-256/);
    await refused("not-json.json", "{ nope", /refused/);

    const link = join(root, "link.json");
    await symlink(good, link);
    const linked = await discoverTrustedRunner(link);
    assert.ok("unavailable" in linked && /not a regular file/.test(linked.unavailable));

    await chmod(program.path, 0o777);
    const loose = await discoverTrustedRunner(good);
    assert.ok("unavailable" in loose && /Runner command .* writable by other users/.test(loose.unavailable));
  });
});

test("[simulated] the command driver re-checks its pinned program and blocks a runner that does not declare every capability", async () => {
  await withRoot(async (root) => {
    const { "nested-seatbelt": _dropped, ...withoutNested } = ALL_DECLARED;
    const program = await writeProgram(root, { ...withoutNested, "nested-seatbelt": false });
    const path = join(root, "config.json");
    await writeFile(path, configBody(program), { mode: 0o600 });
    const found = await discoverTrustedRunner(path);
    assert.ok("config" in found, JSON.stringify(found));
    const config: TrustedRunnerConfig = found.config;

    const result = await preflightRunner(commandRunnerDriver(config), config, false);
    assert.equal(result.status, "blocked");
    assert.deepEqual(result.checks.filter((check) => !check.ok).map((check) => check.name), ["declared-capabilities"]);
    assert.match(result.reason ?? "", /does not declare: nested-seatbelt/);

    const environment = isolatedRunnerEnvironment({ runner: found });
    const preflight = await environment.preflight!();
    assert.equal(preflight.status, "blocked");
    assert.equal(preflight.details.trusted, false, "a kind:simulated runner is never trusted");

    await appendFile(program.path, "// replaced after discovery\n");
    const replaced = await preflightRunner(commandRunnerDriver(config), config, false);
    assert.equal(replaced.status, "blocked");
    assert.deepEqual(replaced.checks.map((check) => [check.name, check.ok, check.basis]), [["driver-digest", false, "independent"]], "the replaced program is never run");
    assert.match(replaced.checks[0]!.detail, /pinned SHA-256/);
  });
});

test("[simulated] the host's own witnesses catch a shared loopback and a readable canary even when the runner reports isolation", async () => {
  const before = (await readdir(await shortTempRoot())).filter((entry) => entry.startsWith("nwk-"));
  for (const [name, probes, check] of [
    ["shared loopback", { leakLoopback: true, conceal: true }, "host-witness"],
    ["host mount", { exposeHostFiles: true, conceal: true }, "host-canary-disclosure"],
  ] as const) {
    const { driver, config } = fakeRunner({ probes });
    const result = await preflightRunner(driver, config, false);
    assert.equal(result.status, "blocked", name);
    assert.deepEqual(result.checks.filter((entry) => !entry.ok).map((entry) => [entry.name, entry.basis]), [[check, "independent"]], name);
  }
  const leak = await preflightRunner(fakeRunner({ probes: { leakLoopback: true, conceal: true } }).driver, fakeRunner().config, false);
  assert.match(leak.checks.find((entry) => entry.name === "host-witness")!.detail, /saw 1 connection/);
  const mount = await preflightRunner(fakeRunner({ probes: { exposeHostFiles: true, conceal: true } }).driver, fakeRunner().config, false);
  assert.match(mount.checks.find((entry) => entry.name === "host-canary-disclosure")!.detail, /canary's secret appeared/);
  const after = (await readdir(await shortTempRoot())).filter((entry) => entry.startsWith("nwk-"));
  assert.deepEqual(after, before, "a canary directory was left behind");
});

test("[simulated] a clean fake runner passes preflight but is never trusted, even if its configuration claims to be a VM", async () => {
  const { driver, config } = fakeRunner();
  const result = await preflightRunner(driver, config, false);
  assert.equal(result.status, "passed", result.reason ?? "");
  assert.equal(result.trusted, false);
  const claimsVm = fakeRunner({ identity: { kind: "vm" } });
  const environment = isolatedRunnerEnvironment({ runner: { config: { ...claimsVm.config, kind: "vm" } }, driver: claimsVm.driver });
  const preflight = await environment.preflight!();
  assert.equal(preflight.status, "passed", preflight.reason ?? "");
  assert.equal(preflight.details.trusted, false, "an injected driver is never trusted");
});

function passedRecord(script: string, simulated = false): ValidationCommandRecord {
  return {
    script,
    command: `npm run --silent ${script}`,
    required: true,
    requires: [],
    status: "passed",
    exitCode: 0,
    timedOut: false,
    durationMs: 1,
    stdoutBytes: 0,
    stderrBytes: 0,
    outputSha256: "0".repeat(64),
    summary: "",
    reason: null,
    tests: null,
    refusals: [],
    simulated,
  };
}

function environmentInfo(kind: ValidationEnvironmentInfo["kind"], real: boolean): ValidationEnvironmentInfo {
  return {
    kind,
    real,
    description: "unit fixture",
    network: { ipBlocked: true, basis: real ? "probed" : "simulated", detail: "" },
    capabilities: Object.fromEntries(VALIDATION_CAPABILITIES.map((capability) => [capability, { available: true, basis: real ? "probed" : "simulated", detail: "" }])) as ValidationEnvironmentInfo["capabilities"],
  };
}

test("[unit] only verified evidence from a trusted real runner lets an isolated validation pass", () => {
  const records = REQUIRED_VALIDATION_SCRIPTS.map((script) => passedRecord(script));
  const attestation = (verified: boolean, real: boolean): ValidationAttestation => ({ verified, real, problems: verified ? [] : ["tampered: x"], record: null });
  const runner = environmentInfo("isolated-runner", true);
  assert.equal(overallValidation(records, runner, attestation(true, true)), "passed");
  assert.equal(overallValidation(records, runner, null), "simulated", "no evidence");
  assert.equal(overallValidation(records, runner, attestation(true, false)), "simulated", "evidence from an untrusted runner");
  assert.equal(overallValidation(records, runner, attestation(false, false)), "failed", "rejected evidence");
  assert.equal(overallValidation(records, environmentInfo("isolated-runner", false), attestation(true, true)), "simulated", "runner not real");
  assert.equal(overallValidation(records, environmentInfo("simulated", false), null), "simulated");
  assert.equal(overallValidation(records.map((record) => ({ ...record, simulated: true })), runner, attestation(true, true)), "simulated");
  assert.equal(overallValidation(records.slice(0, 4), runner, attestation(true, true)), "incomplete", "a required suite has no result");
  const blocked = [...records.slice(0, 4), { ...records[4]!, status: "blocked" as const }];
  assert.equal(overallValidation(blocked, runner, attestation(false, false)), "blocked");
  const failed = [{ ...records[0]!, status: "timed_out" as const }, ...records.slice(1)];
  assert.equal(overallValidation(failed, runner, attestation(true, true)), "failed");
});

test("the fake runner test double is labelled simulated", async () => {
  const { config } = fakeRunner();
  assert.equal(config.kind, "simulated");
  assert.match(await readFile(new URL("./isolated-runner.test-support.ts", import.meta.url), "utf8"), /TEST DOUBLE ONLY/);
});
