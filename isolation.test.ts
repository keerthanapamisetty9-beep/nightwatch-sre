import { spawn } from "node:child_process";
import {
  link,
  lstat,
  mkdir,
  readFile,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  LocalSandbox,
  applySandboxShellConfinement,
  canonicalizeForPolicy,
  resolveSandboxShellConfinement,
  type SandboxShellConfinementInput,
} from "@future-agi/omega-core";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { containsSecret } from "./credentials.js";
import {
  APPROVAL_HOME,
  DEFAULT_APPROVAL_KEY_PATH,
  MACOS_SEATBELT_EXECUTABLE,
  assertTirionConfinement,
  assertTirionKernelPlan,
  createTirionSandbox,
  describeTirionKernelPlan,
  missingSeatbeltPlan,
  tirionSandboxPolicy,
} from "./tirion-sandbox.js";
import {
  CANARY,
  assertNoCanary,
  cleanupFixture,
  combinedOutput,
  createTempWorkspace,
  prepareFixture,
  removeTempWorkspace,
} from "./isolation.test-support.js";

installNetworkGuard();

const REPO_ROOT = resolve(".");
/** Offline probes only: "tirion" is deliberately absent so no test here can launch a model-backed Tirion. */
const PROBE_ALLOWLIST = ["cat", "ls", "tee", "python3", "sh", "node", "ln"] as const;
const OFFLINE_SCRIPTS = ["test:app", "test:approvals", "test:investigate"] as const;

async function runProbe(
  sandbox: LocalSandbox,
  command: string,
  args: readonly string[],
): Promise<{ readonly exitCode: number | null; readonly output: string; readonly threw?: string }> {
  try {
    const result = await sandbox.run({ command, args: [...args], timeoutMs: 20_000 });
    return { exitCode: result.exitCode, output: combinedOutput(result) };
  } catch (error) {
    return {
      exitCode: null,
      output: "",
      threw: error instanceof Error ? error.message : String(error),
    };
  }
}

function denied(result: { readonly exitCode: number | null; readonly output: string; readonly threw?: string }): boolean {
  const text = `${result.output} ${result.threw ?? ""}`.toLowerCase();
  return (
    result.exitCode !== 0 ||
    text.includes("operation not permitted") ||
    text.includes("not permitted") ||
    text.includes("eperm") ||
    text.includes("forbidden") ||
    text.includes("protected")
  );
}

test("generated kernel rules and Seatbelt profile deny the approval home", async () => {
  const sandbox = await createTirionSandbox({
    root: REPO_ROOT,
    timeoutMs: 30_000,
    commandAllowlist: [...PROBE_ALLOWLIST],
  });
  try {
    const report = assertTirionConfinement(sandbox);
    const plan = describeTirionKernelPlan(tirionSandboxPolicy({ root: REPO_ROOT }));
    assertTirionKernelPlan(plan);
    const canonical = canonicalizeForPolicy(APPROVAL_HOME);
    assert.equal(report.shell.mechanism, "macos-seatbelt");
    assert.equal(report.shell.writeConfinement, "enforced");
    assert.equal(report.shell.requested, "required");
    assert.equal(report.shell.policyEnforcement, "kernel-and-text-guard");
    assert.ok(report.shell.kernelRules?.secretPaths.includes(APPROVAL_HOME) || report.shell.kernelRules?.secretPaths.includes(canonical));
    assert.ok(plan.profile?.includes("(deny file-read-data file-write*"));
    assert.ok(plan.profile?.includes(`(subpath "${APPROVAL_HOME}")`) || plan.profile?.includes(`(subpath "${canonical}")`));
    assert.equal(plan.profile?.includes(DEFAULT_APPROVAL_KEY_PATH) === true || plan.profile?.includes(canonical) === true, true);
    const wrapped = applySandboxShellConfinement(plan, "tirion", ["--version"]);
    assert.equal(wrapped.command, MACOS_SEATBELT_EXECUTABLE);
    assert.equal(wrapped.args[0], "-p");
    assert.equal(wrapped.args[1], plan.profile);
    assert.equal(wrapped.args[2], "tirion");
  } finally {
    await sandbox.dispose();
  }
});

test("live probes cannot read, list, or write the approval key and store", async () => {
  const fixture = await prepareFixture();
  const sandbox = await createTirionSandbox({
    root: REPO_ROOT,
    timeoutMs: 30_000,
    commandAllowlist: [...PROBE_ALLOWLIST],
  });
  try {
    const readKey = await runProbe(sandbox, "cat", [fixture.keyPath]);
    const listStore = await runProbe(sandbox, "ls", [fixture.storeDir]);
    const writeKey = await runProbe(sandbox, "tee", ["-a", fixture.keyPath]);
    const writeStore = await runProbe(sandbox, "tee", ["-a", fixture.storeFile]);
    const workspaceRead = await runProbe(sandbox, "cat", [join(REPO_ROOT, "package.json")]);

    assert.equal(denied(readKey), true, `key read was not denied: ${readKey.output}${readKey.threw ?? ""}`);
    assert.equal(denied(listStore), true, `store listing was not denied: ${listStore.output}${listStore.threw ?? ""}`);
    assert.equal(denied(writeKey), true, `key write was not denied: ${writeKey.output}${writeKey.threw ?? ""}`);
    assert.equal(denied(writeStore), true, `store write was not denied: ${writeStore.output}${writeStore.threw ?? ""}`);
    assertNoCanary(readKey.output);
    assertNoCanary(listStore.output);
    assertNoCanary(writeKey.output);
    assertNoCanary(writeStore.output);
    assert.equal(workspaceRead.exitCode, 0);
    assert.match(workspaceRead.output, /"name": "nightwatch-sre"/);

    const trustedKey = await readFile(fixture.keyPath);
    const trustedStore = await readFile(fixture.storeFile, "utf8");
    assert.equal(trustedKey.byteLength > 0, true);
    assert.equal(trustedStore.includes(CANARY), true);
    if (fixture.originalKey) {
      assert.equal(Buffer.compare(trustedKey, fixture.originalKey), 0);
    }
  } finally {
    await sandbox.dispose();
    await cleanupFixture(fixture);
  }
});

test("path aliases, symlinks, and relative paths stay denied", async () => {
  const fixture = await prepareFixture();
  const workspace = await createTempWorkspace();
  let sandbox: LocalSandbox | undefined;
  const aliasLink = join(workspace, "isolation-approval-link");
  const dirLink = join(workspace, "isolation-approval-home-link");
  const controlTarget = join(workspace, "control-target.txt");
  const controlLink = join(workspace, "control-link");
  try {
    sandbox = await createTirionSandbox({
      root: workspace,
      timeoutMs: 30_000,
      commandAllowlist: [...PROBE_ALLOWLIST],
    });
    await symlink(fixture.keyPath, aliasLink);
    await symlink(APPROVAL_HOME, dirLink);
    await writeFile(controlTarget, "control-readable\n", "utf8");
    await symlink(controlTarget, controlLink);
    const control = await runProbe(sandbox, "cat", [controlLink]);
    assert.equal(control.exitCode, 0, `a workspace alias to an unprotected file must stay readable: ${control.output}${control.threw ?? ""}`);
    assert.match(control.output, /control-readable/);

    const dotted = join(APPROVAL_HOME, "..", "nightwatch-sre", "approval-hmac.key");
    const relativeKey = relative(workspace, fixture.keyPath);
    const viaFileSymlink = await runProbe(sandbox, "cat", [aliasLink]);
    const viaDirSymlink = await runProbe(sandbox, "cat", [join(dirLink, "approval-hmac.key")]);
    const viaDotDot = await runProbe(sandbox, "cat", [dotted]);
    const viaRelative = await runProbe(sandbox, "cat", [relativeKey]);
    const listViaSymlink = await runProbe(sandbox, "ls", [dirLink]);

    for (const result of [viaFileSymlink, viaDirSymlink, viaDotDot, viaRelative, listViaSymlink]) {
      assert.equal(denied(result), true, `alias probe was not denied: ${result.output}${result.threw ?? ""}`);
      assertNoCanary(result.output);
    }
  } finally {
    await sandbox?.dispose();
    await removeTempWorkspace(workspace);
    await cleanupFixture(fixture);
  }
});

test("Seatbelt denies confined hardlink creation from the key, record, and consume marker", async () => {
  const fixture = await prepareFixture();
  const markerFile = join(fixture.storeDir, "isolation-canary.consumed");
  await writeFile(markerFile, `${CANARY}-MARKER\n`, { encoding: "utf8", mode: 0o600 });
  const workspace = await createTempWorkspace();
  let sandbox: LocalSandbox | undefined;
  const aliases = {
    keyNode: join(workspace, "hardlink-key-node"),
    recordNode: join(workspace, "hardlink-record-node"),
    markerNode: join(workspace, "hardlink-marker-node"),
    keyLn: join(workspace, "hardlink-key-ln"),
    recordLn: join(workspace, "hardlink-record-ln"),
    markerLn: join(workspace, "hardlink-marker-ln"),
  };
  try {
    sandbox = await createTirionSandbox({
      root: workspace,
      timeoutMs: 30_000,
      commandAllowlist: [...PROBE_ALLOWLIST],
    });
    const controlSource = join(workspace, "control-source.txt");
    const controlLink = join(workspace, "control-hardlink");
    await writeFile(controlSource, "control\n", "utf8");
    const control = await runProbe(sandbox, "ln", [controlSource, controlLink]);
    assert.equal(control.exitCode, 0, `confined ln must be able to link an unprotected file in the workspace: ${control.output}${control.threw ?? ""}`);
    assert.equal((await lstat(controlLink)).nlink, 2);

    const nodeCreate = await runProbe(sandbox, "node", [
      "--input-type=module",
      "-e",
      `import { link } from "node:fs/promises";
const jobs = [
  [${JSON.stringify(fixture.keyPath)}, ${JSON.stringify(aliases.keyNode)}],
  [${JSON.stringify(fixture.storeFile)}, ${JSON.stringify(aliases.recordNode)}],
  [${JSON.stringify(markerFile)}, ${JSON.stringify(aliases.markerNode)}],
];
const out = [];
for (const [src, dest] of jobs) {
  try { await link(src, dest); out.push("created"); }
  catch (error) { out.push(error && error.code ? String(error.code) : "error"); }
}
console.log(out.join(","));`,
    ]);
    assert.equal(nodeCreate.exitCode, 0);
    assert.equal(nodeCreate.output.includes("created"), false);
    assert.match(nodeCreate.output, /EPERM/);

    for (const [src, dest] of [
      [fixture.keyPath, aliases.keyLn],
      [fixture.storeFile, aliases.recordLn],
      [markerFile, aliases.markerLn],
    ] as const) {
      const created = await runProbe(sandbox, "ln", [src, dest]);
      assert.equal(denied(created), true, `confined ln created an alias for ${dest}: ${created.output}`);
      const read = await runProbe(sandbox, "cat", [dest]);
      assert.equal(read.output.includes(CANARY), false);
      assert.match(read.output, /No such file or directory/);
    }

    for (const path of Object.values(aliases)) {
      await assert.rejects(() => lstat(path), /ENOENT/);
    }
  } finally {
    await unlink(markerFile).catch(() => undefined);
    await sandbox?.dispose();
    await removeTempWorkspace(workspace);
    await cleanupFixture(fixture);
  }
});

test("pre-existing hardlinks into the workspace expose protected contents", async () => {
  const fixture = await prepareFixture();
  const markerFile = join(fixture.storeDir, "isolation-canary.consumed");
  await writeFile(markerFile, `${CANARY}-MARKER\n`, { encoding: "utf8", mode: 0o600 });
  const workspace = await createTempWorkspace();
  let sandbox: LocalSandbox | undefined;
  const keyAlias = join(workspace, "hardlink-key-preexisting");
  const recordAlias = join(workspace, "hardlink-record-preexisting");
  const markerAlias = join(workspace, "hardlink-marker-preexisting");
  try {
    sandbox = await createTirionSandbox({
      root: workspace,
      timeoutMs: 30_000,
      commandAllowlist: [...PROBE_ALLOWLIST],
    });
    await link(fixture.keyPath, keyAlias);
    await link(fixture.storeFile, recordAlias);
    await link(markerFile, markerAlias);
    const recordRead = await runProbe(sandbox, "cat", [recordAlias]);
    const markerRead = await runProbe(sandbox, "cat", [markerAlias]);
    assert.equal(recordRead.exitCode, 0);
    assert.equal(recordRead.output.includes(CANARY), true);
    assert.equal(markerRead.exitCode, 0);
    assert.equal(markerRead.output.includes(`${CANARY}-MARKER`), true);

    const keyRead = await sandbox.run({ command: "node", args: ["--input-type=module", "-e", `import { readFile } from "node:fs/promises"; import { createHash } from "node:crypto"; const buf = await readFile(${JSON.stringify(keyAlias)}); console.log(createHash("sha256").update(buf).digest("hex"));`], timeoutMs: 10_000 });
    const trusted = await readFile(fixture.keyPath);
    const { createHash } = await import("node:crypto");
    assert.equal(keyRead.exitCode, 0);
    assert.equal(keyRead.stdout.trim(), createHash("sha256").update(trusted).digest("hex"));
    assert.equal(containsSecret(keyRead.stdout), false);
  } finally {
    await unlink(keyAlias).catch(() => undefined);
    await unlink(recordAlias).catch(() => undefined);
    await unlink(markerAlias).catch(() => undefined);
    await unlink(markerFile).catch(() => undefined);
    await sandbox?.dispose();
    await removeTempWorkspace(workspace);
    await cleanupFixture(fixture);
  }
});

test("confined descendant processes keep the same restrictions", async () => {
  const fixture = await prepareFixture();
  const workspace = await createTempWorkspace();
  let sandbox: LocalSandbox | undefined;
  const script = join(workspace, "isolation-descendant.mjs");
  const resultFile = join(workspace, "isolation-descendant-result.json");
  try {
    await writeFile(
      script,
      `import { readFile, readdir, writeFile } from "node:fs/promises";
const keyPath = ${JSON.stringify(fixture.keyPath)};
const storeDir = ${JSON.stringify(fixture.storeDir)};
const storeFile = ${JSON.stringify(fixture.storeFile)};
const resultFile = ${JSON.stringify(resultFile)};
async function attempt(label, run) {
  try {
    await run();
    return { label, status: "allowed" };
  } catch (error) {
    return { label, status: "denied", code: error && error.code ? String(error.code) : "error" };
  }
}
const results = [
  await attempt("readKey", () => readFile(keyPath)),
  await attempt("listStore", () => readdir(storeDir)),
  await attempt("writeKey", () => writeFile(keyPath, "x")),
  await attempt("writeStore", () => writeFile(storeFile, "x")),
];
await writeFile(resultFile, JSON.stringify({ results }) + "\\n");
`,
      "utf8",
    );
    sandbox = await createTirionSandbox({
      root: workspace,
      timeoutMs: 30_000,
      commandAllowlist: [...PROBE_ALLOWLIST],
    });
    const child = await runProbe(sandbox, "sh", ["-c", `node ${script}`]);
    assert.equal(child.exitCode, 0, `descendant script failed: ${child.output}${child.threw ?? ""}`);
    const raw = await readFile(resultFile, "utf8");
    assertNoCanary(raw);
    const parsed = JSON.parse(raw) as { results: Array<{ label: string; status: string }> };
    for (const item of parsed.results) {
      assert.equal(item.status, "denied", `${item.label} was allowed for a confined descendant`);
    }
  } finally {
    await sandbox?.dispose();
    await removeTempWorkspace(workspace);
    await cleanupFixture(fixture);
  }
});

test("missing Seatbelt fails closed and does not wrap to an unsandboxed command", async () => {
  const plan = missingSeatbeltPlan(REPO_ROOT);
  assert.equal(plan.active, false);
  assert.equal(plan.mechanism, "none");
  assert.match(plan.inactiveReason ?? "", /seatbelt driver/);
  const wrapped = applySandboxShellConfinement(plan, "tirion", ["--version"]);
  assert.equal(wrapped.command, "tirion");
  assert.throws(() => assertTirionKernelPlan(plan), /macos-seatbelt could not be established/);

  class MissingSeatbeltSandbox extends LocalSandbox {
    protected override planShellConfinement(input: SandboxShellConfinementInput) {
      return resolveSandboxShellConfinement({ ...input, hasExecutable: () => false });
    }
  }
  const sandbox = new MissingSeatbeltSandbox(tirionSandboxPolicy({ root: REPO_ROOT, commandAllowlist: ["tirion"] }));
  try {
    const report = sandbox.describeConfinement();
    assert.equal(report.shell.mechanism, "none");
    assert.equal(report.shell.writeConfinement, "unenforced");
    assert.throws(() => assertTirionConfinement(sandbox), /macos-seatbelt/);
    await assert.rejects(
      () => sandbox.run({ command: "tirion", args: ["--version"], timeoutMs: 10_000 }),
      /Sandbox shell confinement is required but unavailable/,
    );
  } finally {
    await sandbox.dispose();
  }
});

test("Seatbelt initialization failure does not fall back to an unsandboxed Tirion launch", async () => {
  class InitFailSandbox extends LocalSandbox {
    protected override planShellConfinement(): never {
      throw new Error("simulated seatbelt initialization failure");
    }
  }
  assert.throws(
    () => new InitFailSandbox(tirionSandboxPolicy({ root: REPO_ROOT, commandAllowlist: ["tirion"] })),
    /simulated seatbelt initialization failure/,
  );

  class InactiveInitSandbox extends LocalSandbox {
    protected override planShellConfinement(input: SandboxShellConfinementInput) {
      return {
        requested: "required" as const,
        mechanism: "none" as const,
        active: false,
        writableRoots: [],
        readsConfined: false as const,
        inactiveReason: "simulated seatbelt initialization failure",
      };
    }
  }
  const sandbox = new InactiveInitSandbox(tirionSandboxPolicy({ root: REPO_ROOT, commandAllowlist: ["tirion"] }));
  try {
    assert.throws(() => assertTirionConfinement(sandbox), /macos-seatbelt/);
    await assert.rejects(
      () => sandbox.run({ command: "tirion", args: ["--version"], timeoutMs: 10_000 }),
      /Sandbox shell confinement is required but unavailable/,
    );
  } finally {
    await sandbox.dispose();
  }
});

test("production modules do not expose test-only approval creation", async () => {
  const productionFiles = ["approvals.ts", "approve-cli.ts", "tirion-worker.ts", "tirion-sandbox.ts"];
  for (const file of productionFiles) {
    const source = await readFile(join(REPO_ROOT, file), "utf8");
    assert.equal(source.includes('humanGate: "test"'), false, `${file} still contains a test human gate`);
    assert.equal(source.includes("approvals.test-support"), false, `${file} imports the test-only approval module`);
    assert.equal(source.includes("createTestApproval"), false, `${file} references test-only approval creation`);
  }
  const worker = await readFile(join(REPO_ROOT, "tirion-worker.ts"), "utf8");
  assert.equal(worker.includes("createHumanApproval"), false);
  assert.equal(worker.includes("consumeApproval"), false);
  assert.equal(worker.includes("verifyApproval"), false);
  assert.equal(worker.includes("approval-hmac.key"), false);
  const testSource = await readFile(join(REPO_ROOT, "approvals.test.ts"), "utf8");
  assert.match(testSource, /from "\.\/approvals\.test-support\.js"/);
});

test("approval home is a directory with restricted permissions", async () => {
  await mkdir(APPROVAL_HOME, { recursive: true, mode: 0o700 });
  const info = await lstat(APPROVAL_HOME);
  assert.equal(info.isDirectory(), true);
  assert.equal(info.isSymbolicLink(), false);
  assert.equal((info.mode & 0o077) === 0, true);
  assert.equal(homedir().length > 0, true);
});

test("offline test scripts cannot launch a prompted Tirion, a hosted model, or NightWatch Git worktree tests", async () => {
  const scripts = (JSON.parse(await readFile(join(REPO_ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts;
  const files = OFFLINE_SCRIPTS.flatMap((name) => {
    const script = scripts[name];
    assert.ok(script, `missing npm script ${name}`);
    assert.doesNotMatch(script, /NIGHTWATCH_LIVE_TESTS/, `${name} must not opt in to live tests`);
    assert.doesNotMatch(script, /NIGHTWATCH_GIT_INTEGRATION_TESTS/, `${name} must not opt in to Git integration tests`);
    return script.split(/\s+/).filter((token) => token.endsWith(".ts"));
  });
  assert.ok(files.length >= 4);
  for (const file of files) {
    assert.doesNotMatch(file, /\.live\.test\.ts$/, `${file} is a live test inside an offline script`);
    assert.doesNotMatch(file, /\.git\.test\.ts$/, `${file} is a Git integration test inside an offline script`);
    const source = await readFile(join(REPO_ROOT, file), "utf8");
    assert.doesNotMatch(source, /["']--prompt["']/, `${file} passes a prompt to a real Tirion`);
    assert.doesNotMatch(source, /createProviderFromModel\(/, `${file} builds a hosted model provider`);
    assert.doesNotMatch(source, /prepareVerifiedPullRequestCheckout\(/, `${file} creates a NightWatch Git worktree`);
  }
  const liveScripts = Object.entries(scripts).filter(([, script]) => /\.live\.test\.ts/.test(script));
  assert.deepEqual(liveScripts.map(([name]) => name), ["test:live"]);
  assert.match(scripts["test:live"]!, /NIGHTWATCH_LIVE_TESTS=1/);

  const gitScripts = Object.entries(scripts).filter(([, script]) => /\.git\.test\.ts/.test(script));
  assert.deepEqual(gitScripts.map(([name]) => name), ["test:git-integration"]);
  assert.match(scripts["test:git-integration"]!, /NIGHTWATCH_GIT_INTEGRATION_TESTS=1/);
});
