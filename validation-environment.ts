import { createHash } from "node:crypto";
import { createServer, type Server } from "node:net";
import { chmod, lstat, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { LocalSandbox } from "@future-agi/omega-core";
import { createValidationSandbox, defaultValidationPath, assertTirionOutputDirectory } from "./tirion-sandbox.js";
import type { DependencyReport } from "./validation-dependencies.js";

/**
 * Runner properties a suite can depend on. None of them can be granted safely inside a Seatbelt sandbox on the
 * operator's own Mac, so they mark exactly which suites need a dedicated, disposable macOS runner.
 *
 * - `nested-seatbelt`: the suite starts its own Seatbelt sandboxes (macOS refuses `sandbox_apply` inside one).
 * - `private-loopback`: the suite listens on and connects to TCP loopback. On macOS loopback is shared with every
 *   host service, so it is only safe on a runner whose loopback belongs to that runner alone.
 * - `disposable-home`: the suite prepares `~/.config/nightwatch-sre` (the approval store and HMAC key). Only safe
 *   when that home belongs to a throwaway runner, never the operator's.
 */
export type ValidationCapability = "nested-seatbelt" | "private-loopback" | "disposable-home";

export const VALIDATION_CAPABILITIES: readonly ValidationCapability[] = ["nested-seatbelt", "private-loopback", "disposable-home"];

export interface RequiredSuite {
  readonly script: string;
  readonly requires: readonly ValidationCapability[];
  readonly why: string;
}

/**
 * Every candidate must pass all of these. The list is fixed here, in the trusted checkout; operators may add
 * scripts but never remove or downgrade one. Requirements were measured by running each suite inside the
 * validation sandbox on macOS (see `scripts/verify-validation-environment.ts`).
 */
export const REQUIRED_VALIDATION_SUITES: readonly RequiredSuite[] = [
  { script: "typecheck", requires: [], why: "tsc --noEmit needs only the clone and its dependencies." },
  {
    script: "test:app",
    requires: ["private-loopback"],
    why: "API, investigator-integration, and demo-deployment tests start HTTP servers on 127.0.0.1.",
  },
  {
    script: "test:approvals",
    requires: ["nested-seatbelt", "disposable-home"],
    why: "isolation.test.ts starts Tirion Seatbelt sandboxes, which first prepare the runner's approval home.",
  },
  {
    script: "test:investigate",
    requires: ["nested-seatbelt", "disposable-home"],
    why: "Tirion plan-worker tests start Seatbelt sandboxes, which first prepare the runner's approval home.",
  },
  {
    script: "test:coding",
    requires: ["nested-seatbelt", "disposable-home", "private-loopback"],
    why: "Tirion coding-worker and patch-validation tests start Seatbelt sandboxes (which first prepare the runner's approval home), and the network-isolation test needs a host loopback listener.",
  },
];

export interface CapabilityEvidence {
  readonly available: boolean;
  /** `probed`: measured in this environment now. `policy`: denied by design. `simulated`: asserted by a test double. */
  readonly basis: "probed" | "policy" | "simulated";
  readonly detail: string;
}

export interface ValidationEnvironmentInfo {
  readonly kind: "local-seatbelt" | "isolated-runner" | "simulated";
  /** True only when commands really execute inside the described isolation. */
  readonly real: boolean;
  readonly description: string;
  readonly network: { readonly ipBlocked: boolean; readonly basis: "probed" | "simulated"; readonly detail: string };
  readonly capabilities: Readonly<Record<ValidationCapability, CapabilityEvidence>>;
  /** Isolated runners only: identity, preflight checks, and the verified transfer. */
  readonly runner?: Readonly<Record<string, unknown>>;
}

export interface SuiteRun {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

/** What the host observed for one suite; an environment's own evidence must agree with it. */
export interface AttestedCommand {
  readonly script: string;
  readonly status: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly durationMs: number;
  readonly outputSha256: string | null;
  readonly summary: string;
  readonly reason: string | null;
}

export interface ValidationAttestation {
  /** The environment's evidence is complete, fresh, untampered, and agrees with what the host observed. */
  readonly verified: boolean;
  /** Verified evidence from a trusted, real runner. Only this can let an isolated-runner validation pass. */
  readonly real: boolean;
  readonly problems: readonly string[];
  readonly record: Readonly<Record<string, unknown>> | null;
}

export interface ValidationEnvironment {
  readonly info: ValidationEnvironmentInfo;
  run(script: string, timeoutMs: number): Promise<SuiteRun>;
  /** Isolated runners: collect and verify the runner's own evidence once every suite has run. */
  attest?(commands: readonly AttestedCommand[]): Promise<ValidationAttestation>;
  dispose(): Promise<void>;
}

/** The exact candidate the environment receives; isolated runners re-verify it on their side. */
export interface CandidateIdentity {
  readonly revision: string;
  readonly tree: string;
  readonly baseRevision: string;
  readonly patchSha256: string;
}

export interface ValidationEnvironmentContext {
  /** The disposable clone, with dependencies already verified. */
  readonly clonePath: string;
  /** Trees the candidate may neither read nor write. */
  readonly deniedPaths: readonly string[];
  /** Trees inside the clone the candidate may read but not write. */
  readonly readOnlyPaths: readonly string[];
  readonly timeoutMs: number;
  readonly candidate?: CandidateIdentity;
  readonly dependencies?: DependencyReport | null;
  /** The planned suites, in order; an isolated runner accepts no others. */
  readonly scripts?: readonly string[];
}

export interface EnvironmentPreflight {
  readonly status: "passed" | "blocked";
  readonly reason: string | null;
  readonly details: Readonly<Record<string, unknown>>;
}

/**
 * Creates the place a candidate's suites run. An isolated runner (a disposable macOS VM with no host credentials,
 * no host mounts beyond the clone, and networking disabled) implements this same contract and reports the
 * capabilities it really has.
 */
export interface ValidationEnvironmentFactory {
  (context: ValidationEnvironmentContext): Promise<ValidationEnvironment>;
  /**
   * Candidate-independent checks run after the approval is verified but before it is consumed, so an environment
   * that cannot run the suites never uses up a human approval.
   */
  readonly preflight?: () => Promise<EnvironmentPreflight>;
}

export class EnvironmentUnavailableError extends Error {
  constructor(
    message: string,
    readonly details: Readonly<Record<string, unknown>> | null = null,
  ) {
    super(message);
    this.name = "EnvironmentUnavailableError";
  }
}

/**
 * The environment broke rather than being merely unavailable: its driver crashed, or it could not prove it cleaned
 * up after itself. Validation that touched such an environment has failed; it must never read as blocked or passed.
 */
export class EnvironmentFailedError extends Error {
  constructor(
    message: string,
    readonly details: Readonly<Record<string, unknown>> | null = null,
  ) {
    super(message);
    this.name = "EnvironmentFailedError";
  }
}

/** Output that means the environment refused something the suite needs, so the suite never really ran. */
const REFUSAL_SIGNATURES: ReadonlyArray<readonly [ValidationCapability, RegExp]> = [
  ["nested-seatbelt", /sandbox_apply: Operation not permitted|sandbox-exec: [^\n]*Operation not permitted/],
  ["private-loopback", /\b(listen|connect|bind) EPERM[^\n]*(127\.0\.0\.1|::1|localhost)/],
  ["disposable-home", /EPERM: operation not permitted, \w+ '[^'\n]*\/\.config\/nightwatch-sre/],
];

/** The digest of one suite's output, computed the same way by the host and by an isolated runner. */
export function suiteOutputSha256(stdout: string, stderr: string): string {
  return createHash("sha256").update(`${stdout}\0${stderr}`).digest("hex");
}

export function environmentRefusals(output: string): ValidationCapability[] {
  return REFUSAL_SIGNATURES.filter(([, pattern]) => pattern.test(output)).map(([capability]) => capability);
}

export function missingCapabilities(info: ValidationEnvironmentInfo, requires: readonly ValidationCapability[]): ValidationCapability[] {
  return requires.filter((capability) => !info.capabilities[capability]?.available);
}

// --- Local Seatbelt environment -----------------------------------------------------------------------------------

interface OutputDirectory {
  readonly path: string;
  readonly dev: number;
  readonly ino: number;
}

/**
 * A temp root short enough for the test runners' IPC sockets, even one validation level deeper. Unix socket paths
 * are limited to 104 bytes on macOS; the per-user temp root is long enough that tsx's
 * `<TMPDIR>/tsx-<uid>/<pid>.pipe` paths are truncated and collide, so /private/tmp is used unless TMPDIR is
 * already short (as it is inside a validation sandbox, where it is the only writable temp root).
 */
export async function shortTempRoot(): Promise<string> {
  const base = await realpath(tmpdir());
  return Buffer.byteLength(base) <= 40 ? base : realpath("/tmp");
}

/** The per-run private directory: temp files, npm cache, and the test runners' IPC sockets. */
async function createOutputDirectory(clonePath: string): Promise<OutputDirectory> {
  const path = await mkdtemp(join(await shortTempRoot(), "nwv-"));
  await chmod(path, 0o700);
  const info = await lstat(path);
  const directory = { path, dev: info.dev, ino: info.ino };
  try {
    assertTirionOutputDirectory(path, clonePath);
    assertTirionOutputDirectory(path, resolve("."));
  } catch (error) {
    await removeOutputDirectory(directory);
    throw error;
  }
  return directory;
}

async function removeOutputDirectory(directory: OutputDirectory): Promise<void> {
  const info = await lstat(directory.path).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (info === null) return;
  if (!info.isDirectory() || info.isSymbolicLink() || info.dev !== directory.dev || info.ino !== directory.ino) {
    throw new Error(`Refusing to remove unexpected validation output path: ${directory.path}`);
  }
  await rm(directory.path, { recursive: true, force: false });
}

/**
 * Placeholders for the credentials some suites only check are configured (monitor and investigation runtime
 * tests). They are never real values, and the network is off. Without them those tests pass only on a machine whose
 * real `.env` is loaded, which validation never allows.
 */
export const VALIDATION_PLACEHOLDER_ENV: Readonly<Record<string, string>> = {
  GEMINI_API_KEY: "nightwatch-offline-validation-placeholder",
  SONAR_TOKEN: "nightwatch-offline-validation-placeholder",
};

function commandEnv(output: OutputDirectory): Record<string, string> {
  // The sandbox pins PATH and HOME itself; npm's user config and cache move into the private output directory.
  return {
    TMPDIR: join(output.path, "t"),
    npm_config_userconfig: join(output.path, "npmrc"),
    npm_config_cache: join(output.path, "npm-cache"),
    npm_config_update_notifier: "false",
    npm_config_fund: "false",
    npm_config_audit: "false",
    npm_config_offline: "true",
    CI: "1",
    LC_ALL: "C",
    TZ: "UTC",
    ...VALIDATION_PLACEHOLDER_ENV,
  };
}

const PROBE_SCRIPT = `
const net = require("node:net");
const { spawnSync } = require("node:child_process");
const [tcpPort, unixPath] = process.argv.slice(2);
const nested = spawnSync("/usr/bin/sandbox-exec", ["-p", "(version 1)(allow default)", "/usr/bin/true"], { encoding: "utf8", timeout: 10000 });
const attempt = (options) => new Promise((done) => {
  const socket = net.connect(options);
  const timer = setTimeout(() => { socket.destroy(); done("timeout"); }, 3000);
  socket.on("connect", () => { clearTimeout(timer); socket.destroy(); done("connected"); });
  socket.on("error", (error) => { clearTimeout(timer); done(error.code || "error"); });
});
(async () => {
  const tcp = await attempt({ host: "127.0.0.1", port: Number(tcpPort) });
  const unix = await attempt({ path: unixPath });
  console.log(JSON.stringify({ nested: { status: nested.status, stderr: String(nested.stderr || "").slice(0, 200) }, tcp, unix }));
})();
`;

interface ProbeResult {
  readonly nested: { readonly status: number | null; readonly stderr: string };
  readonly tcp: string;
  readonly unix: string;
}

function listen(server: Server, target: number | string): Promise<void> {
  return new Promise((done, fail) => {
    server.once("error", fail);
    if (typeof target === "number") server.listen(target, "127.0.0.1", () => done());
    else server.listen(target, () => done());
  });
}

/**
 * Measures, from inside the sandbox, what candidate code can do: start a nested Seatbelt sandbox, reach a host
 * TCP listener on loopback, or reach a host Unix socket outside the private output directory.
 */
async function probe(sandbox: LocalSandbox, output: OutputDirectory): Promise<ProbeResult> {
  const script = join(output.path, "probe.cjs");
  await writeFile(script, PROBE_SCRIPT, { flag: "wx", mode: 0o600 });
  const hostDir = await mkdtemp(join(await shortTempRoot(), "nwp-"));
  const tcpServer = createServer((socket) => socket.destroy());
  const unixServer = createServer((socket) => socket.destroy());
  try {
    await listen(tcpServer, 0);
    const unixPath = join(hostDir, "s");
    await listen(unixServer, unixPath);
    const address = tcpServer.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const result = await sandbox.run({ command: "node", args: [script, String(port), unixPath], timeoutMs: 30_000 });
    const line = result.stdout.trim().split("\n").pop() ?? "";
    try {
      return JSON.parse(line) as ProbeResult;
    } catch {
      throw new EnvironmentUnavailableError(`The sandbox probe did not report (exit ${String(result.exitCode)}).`);
    }
  } finally {
    await new Promise((done) => tcpServer.close(() => done(undefined)));
    await new Promise((done) => unixServer.close(() => done(undefined)));
    await rm(hostDir, { recursive: true, force: true });
    await rm(script, { force: true });
  }
}

const BLOCKED = new Set(["EPERM", "EACCES"]);

/**
 * Candidate suites run under Seatbelt on this Mac: writes only to the clone and a private output directory, the
 * source checkout, NightWatch data, `.env`, the approval home, and Tirion's homes kernel-denied, a pinned PATH, and
 * every IP connection (loopback included) refused. The environment refuses to exist unless its network block is
 * measured working.
 */
export const localSeatbeltEnvironment: ValidationEnvironmentFactory = async (context) => {
  const output = await createOutputDirectory(context.clonePath);
  let sandbox: LocalSandbox | undefined;
  try {
    await mkdir(join(output.path, "t"), { mode: 0o700 });
    sandbox = await createValidationSandbox({
      root: context.clonePath,
      outputDirectory: output.path,
      deniedPaths: context.deniedPaths,
      readOnlyPaths: context.readOnlyPaths,
      commandAllowlist: ["npm", "node"],
      pathDirectories: defaultValidationPath(),
      timeoutMs: context.timeoutMs,
    });
    const measured = await probe(sandbox, output);
    if (!BLOCKED.has(measured.tcp) || !BLOCKED.has(measured.unix)) {
      throw new EnvironmentUnavailableError(
        `Network isolation could not be proven: host loopback TCP ${measured.tcp}, host Unix socket ${measured.unix}.`,
      );
    }
    const nestedAvailable = measured.nested.status === 0;
    const active = sandbox;
    const env = commandEnv(output);
    const info: ValidationEnvironmentInfo = {
      kind: "local-seatbelt",
      real: true,
      description: "macOS Seatbelt on the operator's Mac (validation sandbox profile, network denied).",
      network: {
        ipBlocked: true,
        basis: "probed",
        detail: `Host loopback TCP: ${measured.tcp}; host Unix socket: ${measured.unix}.`,
      },
      capabilities: {
        "nested-seatbelt": {
          available: nestedAvailable,
          basis: "probed",
          detail: nestedAvailable
            ? "sandbox-exec started inside the validation sandbox."
            : `sandbox-exec inside the validation sandbox exited ${String(measured.nested.status)}: ${measured.nested.stderr.trim() || "no output"}`,
        },
        "private-loopback": {
          available: false,
          basis: "policy",
          detail: "macOS has no per-process loopback; allowing TCP loopback would expose every host service, so it stays denied.",
        },
        "disposable-home": {
          available: false,
          basis: "policy",
          detail: "HOME is the operator's; ~/.config/nightwatch-sre holds the real approval store and key and is kernel-denied.",
        },
      },
    };
    return {
      info,
      run: async (script, timeoutMs) => {
        const result = await active.run({ command: "npm", args: ["run", "--silent", script], timeoutMs, env });
        return { exitCode: result.exitCode, timedOut: result.timedOut, stdout: result.stdout, stderr: result.stderr };
      },
      dispose: async () => {
        try {
          await active.dispose();
        } finally {
          await removeOutputDirectory(output);
        }
      },
    };
  } catch (error) {
    await sandbox?.dispose().catch(() => undefined);
    await removeOutputDirectory(output).catch(() => undefined);
    if (error instanceof EnvironmentUnavailableError) throw error;
    throw new EnvironmentUnavailableError(error instanceof Error ? error.message : String(error));
  }
};
