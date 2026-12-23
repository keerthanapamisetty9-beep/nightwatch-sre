import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { test } from "node:test";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { classifySuiteRun, parseTestCounts, REQUIRED_VALIDATION_SCRIPTS } from "./patch-validation.js";
import { prepareDependencies, DependencyError } from "./validation-dependencies.js";
import {
  REQUIRED_VALIDATION_SUITES,
  VALIDATION_PLACEHOLDER_ENV,
  environmentRefusals,
  localSeatbeltEnvironment,
  missingCapabilities,
  type ValidationEnvironmentInfo,
} from "./validation-environment.js";

installNetworkGuard();
const execFileAsync = promisify(execFile);
const NIGHTWATCH_ROOT = resolve(".");

async function tempDir(prefix: string): Promise<string> {
  return mkdtemp(join(await realpath(tmpdir()), prefix));
}

// ---------- required suites ----------

test("the required suite manifest is exactly the five NightWatch suites and every capability need is explained", async () => {
  assert.deepEqual(REQUIRED_VALIDATION_SCRIPTS, ["typecheck", "test:app", "test:approvals", "test:investigate", "test:coding"]);
  const pkg = JSON.parse(await readFile(join(NIGHTWATCH_ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> };
  for (const suite of REQUIRED_VALIDATION_SUITES) {
    assert.equal(typeof pkg.scripts[suite.script], "string", `${suite.script} is missing from package.json`);
    assert.ok(suite.why.length > 20, suite.script);
  }
  assert.deepEqual(REQUIRED_VALIDATION_SUITES.find((suite) => suite.script === "typecheck")?.requires, []);
  assert.deepEqual(REQUIRED_VALIDATION_SUITES.find((suite) => suite.script === "test:app")?.requires, ["private-loopback"]);
  for (const script of ["test:approvals", "test:investigate"]) {
    assert.deepEqual(REQUIRED_VALIDATION_SUITES.find((suite) => suite.script === script)?.requires, ["nested-seatbelt", "disposable-home"], script);
  }
  assert.deepEqual(REQUIRED_VALIDATION_SUITES.find((suite) => suite.script === "test:coding")?.requires, ["nested-seatbelt", "disposable-home", "private-loopback"]);
  assert.ok(Object.values(VALIDATION_PLACEHOLDER_ENV).every((value) => value.includes("placeholder")), "validation never receives real credentials");
});

// ---------- outcome classification (simulated outputs) ----------

const TAP = (counts: Partial<Record<"tests" | "pass" | "fail" | "cancelled" | "skipped" | "todo", number>>) =>
  Object.entries({ tests: 3, pass: 3, fail: 0, cancelled: 0, skipped: 0, todo: 0, ...counts }).map(([k, v]) => `# ${k} ${v}`).join("\n");

test("[simulated] suite outcomes: only a clean, fully passing run is passed", () => {
  const run = (stdout: string, exitCode: number | null = 0, timedOut = false, stderr = "") => classifySuiteRun("test:app", { stdout, stderr, exitCode, timedOut });
  assert.equal(run(TAP({})).status, "passed");
  assert.equal(classifySuiteRun("typecheck", { stdout: "", stderr: "", exitCode: 0, timedOut: false }).status, "passed");
  assert.equal(classifySuiteRun("typecheck", { stdout: "", stderr: "error TS2322", exitCode: 2, timedOut: false }).status, "failed");
  assert.equal(run(TAP({ pass: 2, fail: 1 }), 1).status, "failed");
  assert.equal(run(TAP({}), null, true).status, "timed_out");
  assert.equal(run(TAP({ pass: 2, skipped: 1 })).status, "failed", "a skipped test is not a pass");
  assert.equal(run(TAP({ pass: 2, todo: 1 })).status, "failed");
  assert.equal(run(TAP({ pass: 2, cancelled: 1 })).status, "failed");
  assert.equal(run(TAP({ tests: 0, pass: 0 })).status, "failed", "zero tests is not a pass");
  assert.equal(run("all good").status, "failed", "a test suite must report its results");
  assert.match(run(TAP({ pass: 2, skipped: 1 })).reason ?? "", /1 skipped/);
  assert.deepEqual(parseTestCounts(`# tests 9\n# pass 1\n${TAP({})}`), { tests: 3, pass: 3, fail: 0, cancelled: 0, skipped: 0, todo: 0 }, "the last summary wins");
});

test("[simulated] nested-Seatbelt, loopback, and approval-home refusals mark a suite blocked even when it exits 0", () => {
  const nested = "sandbox-exec: sandbox_apply: Operation not permitted";
  const loopback = "Error: listen EPERM: operation not permitted 127.0.0.1";
  const home = "EPERM: operation not permitted, chmod '/Users/someone/.config/nightwatch-sre'";
  assert.deepEqual(environmentRefusals(nested), ["nested-seatbelt"]);
  assert.deepEqual(environmentRefusals(loopback), ["private-loopback"]);
  assert.deepEqual(environmentRefusals(home), ["disposable-home"]);
  assert.deepEqual(environmentRefusals(`${nested}\n${home}`), ["nested-seatbelt", "disposable-home"]);
  assert.deepEqual(environmentRefusals("EPERM: operation not permitted, open '/etc/hosts'"), []);
  for (const [output, exitCode] of [[nested, 0], [loopback, 1], [home, 1]] as const) {
    const result = classifySuiteRun("test:coding", { stdout: TAP({}), stderr: output, exitCode, timedOut: false });
    assert.equal(result.status, "blocked", output);
  }
  assert.equal(classifySuiteRun("test:coding", { stdout: "", stderr: nested, exitCode: null, timedOut: true }).status, "timed_out");
});

test("[simulated] missing capabilities are computed per suite", () => {
  const info = {
    capabilities: {
      "nested-seatbelt": { available: false, basis: "probed", detail: "" },
      "private-loopback": { available: true, basis: "probed", detail: "" },
      "disposable-home": { available: true, basis: "probed", detail: "" },
    },
  } as unknown as ValidationEnvironmentInfo;
  assert.deepEqual(missingCapabilities(info, []), []);
  assert.deepEqual(missingCapabilities(info, ["private-loopback"]), []);
  assert.deepEqual(missingCapabilities(info, ["nested-seatbelt", "disposable-home"]), ["nested-seatbelt"]);
});

// ---------- real local Seatbelt environment ----------

test("[real sandbox] the local Seatbelt environment measures nested Seatbelt and network isolation and refuses loopback and the real home", async () => {
  const clone = await tempDir("nightwatch-stage4-env-");
  try {
    await writeFile(join(clone, "package.json"), `${JSON.stringify({ name: "probe", private: true, scripts: { "show-env": "node show-env.cjs" } })}\n`);
    await writeFile(
      join(clone, "show-env.cjs"),
      'const { spawnSync } = require("node:child_process");\n' +
        'const nested = spawnSync("/usr/bin/sandbox-exec", ["-p", "(version 1)(allow default)", "/usr/bin/true"], { encoding: "utf8" });\n' +
        "console.log(JSON.stringify({ keys: Object.keys(process.env).sort(), gemini: process.env.GEMINI_API_KEY, sonar: process.env.SONAR_TOKEN, tmp: process.env.TMPDIR, nested: nested.status, stderr: nested.stderr }));\n",
    );
    const environment = await localSeatbeltEnvironment({ clonePath: clone, deniedPaths: [NIGHTWATCH_ROOT], readOnlyPaths: [], timeoutMs: 60_000 });
    let outputPath = "";
    try {
      const { info } = environment;
      assert.deepEqual([info.kind, info.real, info.network.ipBlocked, info.network.basis], ["local-seatbelt", true, true, "probed"]);
      assert.match(info.network.detail, /loopback TCP: (EPERM|EACCES); host Unix socket: (EPERM|EACCES)/);
      assert.equal(info.capabilities["nested-seatbelt"].basis, "probed");
      assert.deepEqual([info.capabilities["private-loopback"].available, info.capabilities["private-loopback"].basis], [false, "policy"]);
      assert.deepEqual([info.capabilities["disposable-home"].available, info.capabilities["disposable-home"].basis], [false, "policy"]);

      const run = await environment.run("show-env", 30_000);
      assert.equal(run.exitCode, 0, run.stderr);
      const seen = JSON.parse(run.stdout.trim().split("\n").pop()!) as { keys: string[]; gemini: string; sonar: string; tmp: string; nested: number | null; stderr: string };
      assert.equal(seen.sonar, VALIDATION_PLACEHOLDER_ENV.SONAR_TOKEN);
      outputPath = resolve(seen.tmp, "..");
      assert.equal(seen.gemini, VALIDATION_PLACEHOLDER_ENV.GEMINI_API_KEY, "only the placeholder reaches the candidate");
      for (const secret of ["GITHUB_TOKEN", "GH_TOKEN", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"]) {
        assert.ok(!seen.keys.includes(secret), `${secret} leaked into the sandbox`);
      }
      assert.ok(Buffer.byteLength(`${seen.tmp}/tsx-501/9999999.pipe`) < 104, "IPC socket paths fit the macOS limit");
      const nestedWorks = seen.nested === 0;
      assert.equal(info.capabilities["nested-seatbelt"].available, nestedWorks, "the probe agrees with a suite's own attempt");
      if (!nestedWorks) {
        assert.match(seen.stderr, /sandbox_apply: Operation not permitted/);
        assert.deepEqual(environmentRefusals(seen.stderr), ["nested-seatbelt"]);
      }
    } finally {
      await environment.dispose();
    }
    await assert.rejects(readdir(outputPath), "the private output directory was removed");
  } finally {
    await rm(clone, { recursive: true, force: true });
  }
});

// ---------- dependency verification ----------

interface FakePackage {
  readonly version: string;
  readonly integrity?: string;
  readonly optional?: boolean;
  readonly installed?: boolean;
  readonly installedVersion?: string;
}

async function dependencyFixture(
  packages: Record<string, FakePackage>,
  options: { readonly manifestDeps?: Record<string, string>; readonly extraInstalled?: string[]; readonly lockfileVersion?: number; readonly noLock?: boolean; readonly hiddenLock?: boolean } = {},
): Promise<{ clone: string; source: string; root: string }> {
  const root = await tempDir("nightwatch-stage4-deps-");
  const clone = join(root, "clone");
  const source = join(root, "store", "node_modules");
  await mkdir(clone, { recursive: true });
  await mkdir(source, { recursive: true });
  const deps = Object.fromEntries(Object.entries(packages).filter(([, p]) => !p.optional).map(([key, p]) => [key.replace(/^node_modules\//, ""), p.version]));
  await writeFile(join(clone, "package.json"), JSON.stringify({ name: "fixture", devDependencies: options.manifestDeps ?? deps }));
  const lockPackages: Record<string, unknown> = { "": { name: "fixture", devDependencies: deps } };
  const hidden: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(packages)) {
    const lockEntry = { version: entry.version, integrity: entry.integrity ?? `sha512-${key}`, ...(entry.optional ? { optional: true } : {}) };
    lockPackages[key] = lockEntry;
    if (entry.installed === false) continue;
    const installedVersion = entry.installedVersion ?? entry.version;
    hidden[key] = { ...lockEntry, version: installedVersion, ...(installedVersion !== entry.version ? { integrity: `sha512-other-${key}` } : {}) };
    await mkdir(join(source, key.replace(/^node_modules\//, "")), { recursive: true });
    await writeFile(join(source, key.replace(/^node_modules\//, ""), "package.json"), JSON.stringify({ name: key, version: installedVersion }));
  }
  for (const extra of options.extraInstalled ?? []) {
    await mkdir(join(source, extra), { recursive: true });
    await writeFile(join(source, extra, "package.json"), JSON.stringify({ name: extra, version: "9.9.9" }));
  }
  if (!options.noLock) {
    await writeFile(join(clone, "package-lock.json"), JSON.stringify({ name: "fixture", lockfileVersion: options.lockfileVersion ?? 3, packages: lockPackages }));
  }
  if (options.hiddenLock !== false) {
    await writeFile(join(source, ".package-lock.json"), JSON.stringify({ name: "fixture", lockfileVersion: 3, packages: hidden }));
  }
  return { clone, source, root };
}

async function expectProblem(promise: Promise<unknown>, code: string, name = code): Promise<void> {
  await assert.rejects(
    promise,
    (error: unknown) => {
      assert.ok(error instanceof DependencyError, `${name}: ${String(error)}`);
      assert.equal(error.code, code, `${name}: ${error.message}`);
      return true;
    },
    `${name} was accepted`,
  );
}

const BASE_PACKAGES: Record<string, FakePackage> = {
  "node_modules/alpha": { version: "1.0.0" },
  "node_modules/@scope/beta": { version: "2.1.0" },
  "node_modules/@esbuild/linux-x64": { version: "0.27.0", optional: true, installed: false },
};

test("dependencies matching the candidate's lockfile are copied and verified; optional platform packages may be absent", async () => {
  const fixture = await dependencyFixture(BASE_PACKAGES);
  try {
    const report = await prepareDependencies(fixture.clone, fixture.source);
    assert.equal(report.status, "verified");
    assert.equal(report.requiredPackages, 2);
    assert.equal(report.absentOptionalPackages, 1);
    assert.match(report.lockfileSha256 ?? "", /^[0-9a-f]{64}$/);
    assert.match(report.treeSha256 ?? "", /^[0-9a-f]{64}$/);
    assert.equal(JSON.parse(await readFile(join(fixture.clone, "node_modules", "alpha", "package.json"), "utf8")).version, "1.0.0");
  } finally {
    await rm(fixture.root, { recursive: true, force: true });
  }
});

test("missing, mismatched, extraneous, unsafe, or unlocked dependencies are rejected, and nothing is installed", async () => {
  type Fixture = { clone: string; source: string; root: string };
  const cases: [string, () => Promise<Fixture>, string, ((f: Fixture) => Promise<void>)?][] = [
    ["missing package", () => dependencyFixture({ ...BASE_PACKAGES, "node_modules/alpha": { version: "1.0.0", installed: false } }), "missing_dependency"],
    ["older version", () => dependencyFixture({ ...BASE_PACKAGES, "node_modules/alpha": { version: "1.0.0", installedVersion: "0.9.0" } }), "version_mismatch"],
    ["extraneous package", () => dependencyFixture(BASE_PACKAGES, { extraInstalled: ["gamma"] }), "extraneous_dependency"],
    ["no lockfile", () => dependencyFixture(BASE_PACKAGES, { noLock: true }), "missing_lockfile"],
    ["lockfile v1", () => dependencyFixture(BASE_PACKAGES, { lockfileVersion: 1 }), "unsupported_lockfile"],
    ["lockfile out of sync", () => dependencyFixture(BASE_PACKAGES, { manifestDeps: { alpha: "^2.0.0" } }), "lockfile_out_of_sync"],
    ["no installed lockfile", () => dependencyFixture(BASE_PACKAGES, { hiddenLock: false }), "missing_installed_lockfile"],
    [
      "symlink escaping the tree",
      () => dependencyFixture(BASE_PACKAGES),
      "unsafe_entry",
      async (f) => symlink("/etc", join(f.source, "alpha", "escape")),
    ],
    [
      "credential-like file",
      () => dependencyFixture(BASE_PACKAGES),
      "unsafe_entry",
      async (f) => writeFile(join(f.source, "alpha", ".env"), "TOKEN=x\n"),
    ],
    [
      "on-disk version differs from the installed lockfile",
      () => dependencyFixture(BASE_PACKAGES),
      "version_mismatch",
      async (f) => writeFile(join(f.source, "alpha", "package.json"), JSON.stringify({ name: "alpha", version: "6.6.6" })),
    ],
  ];
  for (const [name, create, code, mutate] of cases) {
    const fixture = await create();
    try {
      await mutate?.(fixture);
      await expectProblem(prepareDependencies(fixture.clone, fixture.source), code, name);
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  }
});

test("invalid dependency sources are refused before anything is copied", async () => {
  const fixture = await dependencyFixture(BASE_PACKAGES);
  try {
    await expectProblem(prepareDependencies(fixture.clone, undefined), "missing_source");
    await expectProblem(prepareDependencies(fixture.clone, "node_modules"), "invalid_source");
    await expectProblem(prepareDependencies(fixture.clone, join(fixture.root, "store")), "invalid_source");
    await expectProblem(prepareDependencies(fixture.clone, join(fixture.root, "missing", "node_modules")), "invalid_source");
    const link = join(fixture.root, "link", "node_modules");
    await mkdir(join(fixture.root, "link"));
    await symlink(fixture.source, link);
    await expectProblem(prepareDependencies(fixture.clone, link), "invalid_source");
    await mkdir(join(fixture.clone, "vendor", "node_modules"), { recursive: true });
    await expectProblem(prepareDependencies(fixture.clone, join(fixture.clone, "vendor", "node_modules")), "invalid_source");
    await assert.rejects(readdir(join(fixture.clone, "node_modules")), "nothing was copied");
  } finally {
    await rm(fixture.root, { recursive: true, force: true });
  }
  const bare = await tempDir("nightwatch-stage4-nodeps-");
  try {
    await writeFile(join(bare, "package.json"), JSON.stringify({ name: "bare", scripts: {} }));
    assert.equal((await prepareDependencies(bare, undefined)).status, "not_required");
  } finally {
    await rm(bare, { recursive: true, force: true });
  }
});

test("[real repository] NightWatch's own node_modules verifies against its own lockfile, copying only dependency inputs", async () => {
  const clone = await tempDir("nightwatch-stage4-realdeps-");
  try {
    for (const file of ["package.json", "package-lock.json"]) {
      await writeFile(join(clone, file), await readFile(join(NIGHTWATCH_ROOT, file)));
    }
    const report = await prepareDependencies(clone, join(NIGHTWATCH_ROOT, "node_modules"));
    assert.equal(report.status, "verified", JSON.stringify(report));
    const lock = JSON.parse(await readFile(join(NIGHTWATCH_ROOT, "package-lock.json"), "utf8")) as { packages: Record<string, { optional?: boolean }> };
    const entries = Object.keys(lock.packages).filter((key) => key !== "");
    assert.equal(report.requiredPackages + report.absentOptionalPackages, entries.length);
    assert.deepEqual((await readdir(clone)).sort(), ["node_modules", "package-lock.json", "package.json"], "only dependency inputs are present");
    const { stdout } = await execFileAsync("/usr/bin/find", [join(clone, "node_modules"), "-maxdepth", "1", "-mindepth", "1"]);
    const installed = JSON.parse(await readFile(join(clone, "node_modules", ".package-lock.json"), "utf8")) as { packages: Record<string, unknown> };
    assert.ok(Object.keys(installed.packages).every((key) => key in lock.packages), "every installed package is in the candidate's lockfile");
    assert.deepEqual(
      stdout.trim().split("\n").map((path) => path.slice(join(clone, "node_modules").length + 1)).sort(),
      [".bin", ".package-lock.json", ...new Set(Object.keys(installed.packages).map((key) => key.split("/")[1]!))].sort(),
      "the copy holds exactly the locked packages",
    );

    const tampered = JSON.parse(await readFile(join(clone, "package-lock.json"), "utf8")) as { packages: Record<string, { version: string }> };
    const target = entries.find((key) => key === "node_modules/typescript")!;
    tampered.packages[target]!.version = "0.0.1";
    const second = await tempDir("nightwatch-stage4-realdeps-mismatch-");
    try {
      await writeFile(join(second, "package.json"), await readFile(join(NIGHTWATCH_ROOT, "package.json")));
      await writeFile(join(second, "package-lock.json"), JSON.stringify(tampered));
      await expectProblem(prepareDependencies(second, join(NIGHTWATCH_ROOT, "node_modules")), "version_mismatch");
    } finally {
      await rm(second, { recursive: true, force: true });
    }
  } finally {
    await rm(clone, { recursive: true, force: true });
  }
});
