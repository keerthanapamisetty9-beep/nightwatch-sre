import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { createReadStream } from "node:fs";
import { chmod, lstat, mkdtemp, readdir, readFile, readlink, rm, writeFile } from "node:fs/promises";
import { createServer, isIP } from "node:net";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { compareCodeUnits } from "./compare.js";
import { redactSecrets } from "./credentials.js";
import { APPROVAL_HOME } from "./tirion-sandbox.js";
import { dependencyTreeDigest } from "./validation-dependencies.js";
import {
  EnvironmentFailedError,
  EnvironmentUnavailableError,
  VALIDATION_CAPABILITIES,
  VALIDATION_PLACEHOLDER_ENV,
  shortTempRoot,
  suiteOutputSha256,
  type AttestedCommand,
  type CandidateIdentity,
  type CapabilityEvidence,
  type EnvironmentPreflight,
  type ValidationAttestation,
  type ValidationCapability,
  type ValidationEnvironment,
  type ValidationEnvironmentContext,
  type ValidationEnvironmentFactory,
  type ValidationEnvironmentInfo,
} from "./validation-environment.js";

const execFileAsync = promisify(execFile);

// --- Contract -----------------------------------------------------------------------------------------------------

export const RUNNER_CONTRACT = "nightwatch-isolated-runner/v1";
export const RUNNER_CONFIG_SCHEMA = "nightwatch-isolated-runner-config/v1";
export const RUNNER_VALIDATION_SCHEMA = "nightwatch-runner-validation/v1";
export const RUNNER_EVIDENCE_SCHEMA = "nightwatch-runner-evidence/v1";
export const ISOLATED_EVIDENCE_SCHEMA = "nightwatch-isolated-validation/v1";
export const DEFAULT_RUNNER_CONFIG_PATH = join(APPROVAL_HOME, "isolated-runner.json");

/** What full validation needs from a runner, stated wherever a runner is missing or refused. */
export const RUNNER_REQUIREMENT =
  "Full validation needs a disposable macOS VM runner with the same CPU architecture as this Mac, its own Seatbelt (nested sandboxes allowed), a private loopback, a throwaway home directory, no host mounts or credentials, and no external network, registered by the operator in the isolated-runner configuration.";

/**
 * Everything a runner must provide. The first three are what the suites need (see REQUIRED_VALIDATION_SUITES);
 * the rest are what keeps the host safe while they run.
 */
export type RunnerCapability = ValidationCapability | "network-isolation" | "filesystem-isolation" | "no-host-credentials";
export const REQUIRED_RUNNER_CAPABILITIES: readonly RunnerCapability[] = [
  ...VALIDATION_CAPABILITIES,
  "network-isolation",
  "filesystem-isolation",
  "no-host-credentials",
];

export interface RunnerIdentity {
  readonly id: string;
  readonly version: string;
  /** `vm`: a disposable virtual machine. `simulated`: a test double or dry-run runner whose results never pass. */
  readonly kind: "vm" | "simulated";
  /** The VM image the runner boots, so evidence names exactly what ran. */
  readonly imageDigest: string;
}

export interface RunnerPlatform {
  readonly os: string;
  readonly osVersion: string;
  readonly arch: string;
}

export interface RunnerDeclaration {
  readonly contract: string;
  readonly identity: RunnerIdentity;
  readonly platform: RunnerPlatform;
  /** The runner must explicitly declare every capability in {@link REQUIRED_RUNNER_CAPABILITIES}. */
  readonly capabilities: Readonly<Record<string, boolean>>;
}

/** Sent to the runner's preflight. The host keeps independent witnesses for the loopback and filesystem checks. */
export interface RunnerPreflightRequest {
  readonly contract: string;
  readonly nonce: string;
  /** A host listener the runner must fail to reach; the host counts connections itself. */
  readonly hostWitness: { readonly address: string; readonly port: number };
  /** A host file holding a secret nonce; the runner must not be able to read it. */
  readonly canaryPath: string;
  /** Host paths the runner must report as not accessible. */
  readonly protectedPaths: readonly string[];
  /** External endpoints the runner must fail to reach. */
  readonly externalTargets: readonly string[];
}

export interface RunnerProbe {
  readonly ok: boolean;
  readonly detail: string;
}

export interface RunnerPreflightReport {
  readonly nonce: string;
  readonly identity: RunnerIdentity;
  readonly platform: RunnerPlatform;
  readonly nestedSeatbelt: RunnerProbe;
  readonly privateLoopback: RunnerProbe & { readonly hostWitnessReached: boolean };
  readonly disposableHome: RunnerProbe & { readonly approvalHomePresent: boolean };
  readonly externalNetwork: { readonly blocked: boolean; readonly attempts: readonly { readonly target: string; readonly result: string }[] };
  readonly hostPaths: readonly { readonly path: string; readonly accessible: boolean }[];
  readonly canary: { readonly accessible: boolean };
  /** Names only, of the environment the suites will see. */
  readonly environmentVariables: readonly string[];
  /** Credential files found in the runner (for example ~/.ssh keys); must be empty. */
  readonly credentialFiles: readonly string[];
}

/** The staged directory handed to the runner: `workspace/` and `validation.json`, nothing else. */
export interface TransferBundle {
  readonly directory: string;
  readonly workspace: "workspace";
  readonly configFile: "validation.json";
  readonly workspaceSha256: string;
  readonly configSha256: string;
}

/** What the runner measured on its own side after receiving the bundle. */
export interface RunnerWorkspaceReport {
  readonly nonce: string;
  readonly sessionId: string;
  readonly workspaceSha256: string;
  readonly configSha256: string;
  readonly headRevision: string;
  readonly headTree: string;
  readonly dependencyTreeSha256: string | null;
}

export interface RunnerSuiteResult {
  readonly script: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  /** The runner stopped (VM crash, lost connection) before the suite finished. */
  readonly interrupted?: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly startedAt: string;
  readonly completedAt: string;
  /** `failed`: the suite's processes could not all be stopped. Absent from runners that predate it. */
  readonly cleanup?: "clean" | "failed";
}

export interface RunnerSuiteEvidence {
  readonly script: string;
  readonly command: readonly string[];
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly durationMs: number;
  readonly outputSha256: string;
  readonly startedAt: string;
  readonly completedAt: string;
  /** Whether the runner confirmed the suite left no processes behind. Absent from runners that predate it. */
  readonly cleanup?: "clean" | "failed";
}

/** The runner's own record of the session, sealed with {@link evidenceDigest}. */
export interface RunnerEvidence {
  readonly schema: typeof RUNNER_EVIDENCE_SCHEMA;
  readonly nonce: string;
  readonly sessionId: string;
  readonly runner: RunnerIdentity;
  readonly candidate: { readonly revision: string; readonly tree: string; readonly patchSha256: string };
  readonly workspaceSha256: string;
  readonly dependencyTreeSha256: string | null;
  readonly suites: readonly RunnerSuiteEvidence[];
  readonly startedAt: string;
  readonly completedAt: string;
  readonly completed: boolean;
  /** The driver program's own SHA-256 and the VM tool it drove; both must equal the operator's pins. */
  readonly driverSha256?: string;
  readonly vmToolSha256?: string;
  /** The driver's session state when it issued this record; `completed: true` requires `completed`. */
  readonly phase?: string;
  readonly evidenceSha256: string;
}

export interface RunnerSession {
  readonly sessionId: string;
  /** Copy the bundle into the disposable workspace and re-verify the candidate and dependencies there. */
  receive(bundle: TransferBundle): Promise<RunnerWorkspaceReport>;
  /** Run `npm run --silent <script>` for one script named in the bundle's validation.json; nothing else. */
  runSuite(script: string, timeoutMs: number): Promise<RunnerSuiteResult>;
  finish(): Promise<RunnerEvidence>;
  /** Destroy the VM and its workspace. */
  destroy(): Promise<void>;
}

export interface IsolatedRunnerDriver {
  describe(): Promise<RunnerDeclaration>;
  preflight(request: RunnerPreflightRequest): Promise<RunnerPreflightReport>;
  open(request: { readonly nonce: string; readonly runnerId: string }): Promise<RunnerSession>;
}

export class RunnerProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RunnerProtocolError";
  }
}

/** The runner refused to proceed because its environment is unsafe or the transfer did not verify. */
export class RunnerBlockedError extends RunnerProtocolError {
  constructor(message: string) {
    super(message);
    this.name = "RunnerBlockedError";
  }
}

export class RunnerInterruptedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RunnerInterruptedError";
  }
}

/** The runner crashed or could not confirm its cleanup; anything it touched counts as failed validation. */
export class RunnerCrashedError extends EnvironmentFailedError {
  constructor(message: string) {
    super(message);
    this.name = "RunnerCrashedError";
  }
}

/**
 * Exit codes of a command runner, layered on the v1 contract (which only says "non-zero is an error"):
 * 0 answered, 2 refused the request, 3 blocked (unsafe environment or unverified transfer), 130 interrupted.
 * Anything else, a signal, or an answer that is not JSON is a crash.
 */
export const RUNNER_EXIT = { refused: 2, blocked: 3, interrupted: 130 } as const;

// --- Helpers ------------------------------------------------------------------------------------------------------

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function reasonOf(error: unknown): string {
  return redactSecrets(error instanceof Error ? error.message : String(error));
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort(compareCodeUnits);
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}

/** SHA-256 of the canonical JSON of a record without its own `evidenceSha256` field. */
export function evidenceDigest(record: unknown): string {
  const { evidenceSha256: _omitted, ...rest } = asRecord(record);
  return sha256(canonicalJson(rest));
}

export function sealEvidence<T extends object>(record: T): T & { readonly evidenceSha256: string } {
  return { ...record, evidenceSha256: evidenceDigest(record) };
}

async function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const expired = new Promise<never>((_, fail) => {
    timer = setTimeout(() => fail(new RunnerInterruptedError(`The runner did not answer ${label} within ${ms} ms.`)), ms);
  });
  try {
    return await Promise.race([promise, expired]);
  } finally {
    clearTimeout(timer);
  }
}

export function hostArch(): string {
  return process.arch;
}

const IDENTITY_FIELD = /^[A-Za-z0-9._+-]{1,64}$/;
const IMAGE_DIGEST = /^sha256:[0-9a-f]{64}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const GIT_SHA = /^[0-9a-f]{40}$/;

function parseIdentity(value: unknown): RunnerIdentity | null {
  const record = asRecord(value);
  if (
    typeof record.id !== "string" || !IDENTITY_FIELD.test(record.id) ||
    typeof record.version !== "string" || !IDENTITY_FIELD.test(record.version) ||
    (record.kind !== "vm" && record.kind !== "simulated") ||
    typeof record.imageDigest !== "string" || !IMAGE_DIGEST.test(record.imageDigest)
  ) {
    return null;
  }
  return { id: record.id, version: record.version, kind: record.kind, imageDigest: record.imageDigest };
}

function sameIdentity(identity: RunnerIdentity | null, expected: RunnerIdentity): boolean {
  return identity !== null && identity.id === expected.id && identity.version === expected.version && identity.kind === expected.kind && identity.imageDigest === expected.imageDigest;
}

function describeIdentity(identity: RunnerIdentity | null): string {
  return identity ? `${identity.id} ${identity.version} (${identity.kind}, ${identity.imageDigest})` : "a malformed identity";
}

// --- Trusted runner configuration ---------------------------------------------------------------------------------

/** A file that identifies the VM image (for example its disk, NVRAM, and config), pinned by SHA-256. */
export interface PinnedImageFile {
  readonly path: string;
  readonly sha256: string;
}

/** The VM a `vm` runner drives. Every part the host can check itself is pinned here. */
export interface RunnerVmConfig {
  /** The VM tool (tart-compatible CLI) the driver uses; refused unless its SHA-256 still matches. */
  readonly tool: string;
  readonly toolSha256: string;
  /** The local image each session is cloned from. */
  readonly image: string;
  /** The image's files; `imageDigest` must be {@link vmImageDigest} of these, and the host re-hashes them. */
  readonly imageFiles: readonly PinnedImageFile[];
  /** Where the driver keeps per-session state on this Mac (operator-private). */
  readonly stateDirectory: string;
}

/** Operator-written, never model-chosen: which runner is trusted and the exact program that drives it. */
export interface TrustedRunnerConfig extends RunnerIdentity {
  readonly schema: typeof RUNNER_CONFIG_SCHEMA;
  /** Absolute path of the runner driver program (for example a wrapper around a VM tool). */
  readonly command: string;
  /** The driver program is refused unless its SHA-256 still matches. */
  readonly commandSha256: string;
  /** The host address a runner would use to reach this Mac; the loopback witness listens here. */
  readonly hostWitnessAddress: string;
  /** Required for `kind: "vm"`: the pinned VM tool and image. */
  readonly vm?: RunnerVmConfig;
}

/** The image identity both host and driver compute: SHA-256 of the canonical, path-sorted list of pinned files. */
export function vmImageDigest(files: readonly PinnedImageFile[]): string {
  const entries = files.map((file) => ({ path: file.path, sha256: file.sha256 })).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return `sha256:${sha256(canonicalJson(entries))}`;
}

export type RunnerDiscovery = { readonly config: TrustedRunnerConfig } | { readonly unavailable: string };

/** Configs read from an operator-owned file. Only these, driven by their own pinned command, can be trusted. */
const LOADED_CONFIGS = new WeakSet<TrustedRunnerConfig>();
const MAX_CONFIG_BYTES = 64 * 1024;

function currentUid(): number | null {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

async function assertOperatorFile(path: string, label: string, allowRoot: boolean): Promise<Buffer> {
  if (!isAbsolute(path)) throw new Error(`${label} must be an absolute path.`);
  const info = await lstat(path).catch(() => null);
  if (!info) throw new Error(`${label} ${path} does not exist.`);
  if (info.isSymbolicLink() || !info.isFile()) throw new Error(`${label} ${path} is not a regular file.`);
  const uid = currentUid();
  if (uid !== null && info.uid !== uid && !(allowRoot && info.uid === 0)) throw new Error(`${label} ${path} is not owned by the operator.`);
  if ((info.mode & 0o022) !== 0) throw new Error(`${label} ${path} is writable by other users.`);
  if (info.size > (label === "Runner command" ? 256 * 1024 * 1024 : MAX_CONFIG_BYTES)) throw new Error(`${label} ${path} is too large.`);
  return readFile(path);
}

async function assertRunnerCommand(config: TrustedRunnerConfig): Promise<void> {
  const body = await assertOperatorFile(config.command, "Runner command", true);
  if (((await lstat(config.command)).mode & 0o100) === 0) throw new Error(`Runner command ${config.command} is not executable.`);
  if (sha256(body) !== config.commandSha256) {
    throw new Error(`Runner command ${config.command} does not match its pinned SHA-256; it may have been replaced.`);
  }
}

async function hashFile(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
  return hash.digest("hex");
}

/** A host file the host checks itself, whatever its size: regular, operator- or root-owned, not writable by others, same hash. */
async function assertPinnedFile(path: string, expected: string, label: string): Promise<void> {
  if (!isAbsolute(path)) throw new Error(`${label} must be an absolute path.`);
  const info = await lstat(path).catch(() => null);
  if (!info) throw new Error(`${label} ${path} does not exist.`);
  if (info.isSymbolicLink() || !info.isFile()) throw new Error(`${label} ${path} is not a regular file.`);
  const uid = currentUid();
  if (uid !== null && info.uid !== uid && info.uid !== 0) throw new Error(`${label} ${path} is not owned by the operator or root.`);
  if ((info.mode & 0o022) !== 0) throw new Error(`${label} ${path} is writable by other users.`);
  if ((await hashFile(path)) !== expected) throw new Error(`${label} ${path} does not match its pinned SHA-256; it may have been replaced.`);
}

async function assertVmTool(vm: RunnerVmConfig): Promise<void> {
  await assertPinnedFile(vm.tool, vm.toolSha256, "VM tool");
  if (((await lstat(vm.tool)).mode & 0o100) === 0) throw new Error(`VM tool ${vm.tool} is not executable.`);
}

/** Re-hashes every pinned image file and recomputes the image identity. */
async function measureVmImage(vm: RunnerVmConfig): Promise<string> {
  for (const file of vm.imageFiles) await assertPinnedFile(file.path, file.sha256, "VM image file");
  return vmImageDigest(vm.imageFiles);
}

const VM_IMAGE_NAME = /^[A-Za-z0-9._-]{1,64}$/;

function parseVmConfig(value: unknown, problems: string[]): RunnerVmConfig | undefined {
  if (value === undefined) return undefined;
  const record = asRecord(value);
  const before = problems.length;
  if (typeof record.tool !== "string" || !isAbsolute(record.tool)) problems.push("vm.tool must be an absolute path");
  if (typeof record.toolSha256 !== "string" || !SHA256_HEX.test(record.toolSha256)) problems.push("vm.toolSha256 must be a SHA-256 hex digest");
  if (typeof record.image !== "string" || !VM_IMAGE_NAME.test(record.image)) problems.push("vm.image must be a plain VM name");
  if (typeof record.stateDirectory !== "string" || !isAbsolute(record.stateDirectory)) problems.push("vm.stateDirectory must be an absolute path");
  const files = asArray(record.imageFiles).map(asRecord);
  if (files.length < 1 || files.length > 16 || files.length !== asArray(record.imageFiles).length) problems.push("vm.imageFiles must list 1 to 16 pinned files");
  for (const file of files) {
    if (typeof file.path !== "string" || !isAbsolute(file.path) || typeof file.sha256 !== "string" || !SHA256_HEX.test(file.sha256) || Object.keys(file).some((key) => key !== "path" && key !== "sha256")) {
      problems.push("each vm.imageFiles entry needs an absolute path and a SHA-256 hex digest, nothing else");
      break;
    }
  }
  if (new Set(files.map((file) => file.path)).size !== files.length) problems.push("vm.imageFiles lists a path twice");
  const unknown = Object.keys(record).filter((key) => !["tool", "toolSha256", "image", "imageFiles", "stateDirectory"].includes(key));
  if (unknown.length > 0) problems.push(`unknown vm fields: ${unknown.join(", ")}`);
  if (problems.length > before) return undefined;
  return Object.freeze({
    tool: record.tool as string,
    toolSha256: record.toolSha256 as string,
    image: record.image as string,
    imageFiles: Object.freeze(files.map((file) => Object.freeze({ path: file.path as string, sha256: file.sha256 as string }))),
    stateDirectory: record.stateDirectory as string,
  });
}

function parseConfig(raw: unknown): TrustedRunnerConfig {
  const record = asRecord(raw);
  const identity = parseIdentity(record);
  const problems: string[] = [];
  if (record.schema !== RUNNER_CONFIG_SCHEMA) problems.push(`schema must be ${RUNNER_CONFIG_SCHEMA}`);
  if (!identity) problems.push("id, version, kind (vm or simulated), and imageDigest (sha256:<hex>) are required");
  if (typeof record.command !== "string" || !isAbsolute(record.command)) problems.push("command must be an absolute path");
  if (typeof record.commandSha256 !== "string" || !SHA256_HEX.test(record.commandSha256)) problems.push("commandSha256 must be a SHA-256 hex digest");
  if (typeof record.hostWitnessAddress !== "string" || isIP(record.hostWitnessAddress) === 0) problems.push("hostWitnessAddress must be an IP address");
  const vm = parseVmConfig(record.vm, problems);
  if (identity?.kind === "vm" && record.vm === undefined) problems.push("a vm runner needs a vm block pinning its VM tool and image files");
  if (identity && vm && identity.imageDigest !== vmImageDigest(vm.imageFiles)) problems.push("imageDigest must be the digest of vm.imageFiles");
  const unknown = Object.keys(record).filter((key) => !["schema", "id", "version", "kind", "imageDigest", "command", "commandSha256", "hostWitnessAddress", "vm"].includes(key));
  if (unknown.length > 0) problems.push(`unknown fields: ${unknown.join(", ")}`);
  if (problems.length > 0 || !identity) throw new Error(problems.join("; "));
  return Object.freeze({
    schema: RUNNER_CONFIG_SCHEMA,
    ...identity,
    command: record.command as string,
    commandSha256: record.commandSha256 as string,
    hostWitnessAddress: record.hostWitnessAddress as string,
    ...(vm ? { vm } : {}),
  });
}

/**
 * Finds the operator's trusted runner. A missing, unreadable, loosely-permissioned, or malformed configuration, or a
 * driver program whose hash changed, means there is no runner; there is never a local fallback.
 */
export async function discoverTrustedRunner(path: string = DEFAULT_RUNNER_CONFIG_PATH): Promise<RunnerDiscovery> {
  if (!isAbsolute(path)) {
    return { unavailable: "The isolated runner configuration path must be absolute." };
  }
  if (!(await lstat(path).then(() => true, () => false))) {
    return { unavailable: `No isolated runner is configured: ${path} does not exist. ${RUNNER_REQUIREMENT}` };
  }
  try {
    const body = await assertOperatorFile(path, "Runner configuration", false);
    const config = parseConfig(JSON.parse(body.toString("utf8")) as unknown);
    await assertRunnerCommand(config);
    if (config.vm) {
      await assertVmTool(config.vm);
      await measureVmImage(config.vm);
    }
    LOADED_CONFIGS.add(config);
    return { config };
  } catch (error) {
    return { unavailable: `The isolated runner configuration was refused: ${reasonOf(error)}` };
  }
}

// --- Command driver -----------------------------------------------------------------------------------------------

const MAX_RUNNER_OUTPUT = 32 * 1024 * 1024;

function runnerCommandEnv(): Record<string, string> {
  return {
    // System directories first; the Homebrew prefixes only so a `#!/usr/bin/env node` driver finds Node.
    PATH: "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
    HOME: homedir(),
    LANG: "C",
    LC_ALL: "C",
  };
}

/**
 * One request to the operator's runner program: `<command> <op>` with a JSON request on stdin and one JSON object
 * on stdout. The program's hash is re-checked before every call, and it gets no host credentials in its environment.
 */
async function invokeRunnerCommand(config: TrustedRunnerConfig, op: string, payload: object, timeoutMs: number): Promise<unknown> {
  await assertRunnerCommand(config);
  if (config.vm) await assertVmTool(config.vm);
  const vm = config.vm ? { vm: { tool: config.vm.tool, toolSha256: config.vm.toolSha256, image: config.vm.image, imageFiles: config.vm.imageFiles, stateDirectory: config.vm.stateDirectory } } : {};
  return new Promise((done, fail) => {
    const child = spawn(config.command, [op], { env: runnerCommandEnv(), stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    let outBytes = 0;
    let err = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.stdout.on("data", (chunk: Buffer) => {
      outBytes += chunk.length;
      if (outBytes > MAX_RUNNER_OUTPUT) child.kill("SIGKILL");
      else out.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      err = `${err}${chunk.toString("utf8")}`.slice(-4096);
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      fail(new RunnerCrashedError(`The runner program could not start: ${reasonOf(error)}`));
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const said = redactSecrets(err.trim()) || "no output";
      if (timedOut) return fail(new RunnerCrashedError(`The runner program hung in ${op} and was killed after ${timeoutMs} ms; its cleanup is unconfirmed.`));
      if (outBytes > MAX_RUNNER_OUTPUT) return fail(new RunnerCrashedError(`The runner program's ${op} answer exceeded ${MAX_RUNNER_OUTPUT} bytes.`));
      if (code === RUNNER_EXIT.refused) return fail(new RunnerProtocolError(`The runner program refused ${op}: ${said}`));
      if (code === RUNNER_EXIT.blocked) return fail(new RunnerBlockedError(`The runner program blocked ${op}: ${said}`));
      if (code === RUNNER_EXIT.interrupted) return fail(new RunnerInterruptedError(`The runner program was interrupted during ${op}: ${said}`));
      if (code !== 0) {
        return fail(new RunnerCrashedError(`The runner program crashed during ${op} (${signal ? `signal ${signal}` : `exit ${String(code)}`}): ${said}`));
      }
      try {
        done(JSON.parse(Buffer.concat(out).toString("utf8")) as unknown);
      } catch {
        fail(new RunnerCrashedError(`The runner program's ${op} answer is not JSON.`));
      }
    });
    child.stdin.on("error", () => undefined);
    child.stdin.end(JSON.stringify({ ...payload, contract: RUNNER_CONTRACT, op, ...vm }));
  });
}

/** Drivers that run the operator's pinned program; only these get the host's driver-digest check and evidence pin. */
const COMMAND_DRIVERS = new WeakSet<IsolatedRunnerDriver>();

export function commandRunnerDriver(config: TrustedRunnerConfig): IsolatedRunnerDriver {
  const call = (op: string, payload: object, timeoutMs: number) => invokeRunnerCommand(config, op, payload, timeoutMs);
  const driver: IsolatedRunnerDriver = {
    describe: async () => (await call("describe", {}, 30_000)) as RunnerDeclaration,
    preflight: async (request) => (await call("preflight", request, 600_000)) as RunnerPreflightReport,
    open: async (request) => {
      const opened = asRecord(await call("open", request, 900_000));
      const sessionId = opened.sessionId;
      if (typeof sessionId !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(sessionId)) {
        throw new RunnerProtocolError("The runner did not return a usable session id.");
      }
      return {
        sessionId,
        receive: async (bundle) => (await call("receive", { sessionId, bundle }, 30 * 60_000)) as RunnerWorkspaceReport,
        runSuite: async (script, timeoutMs) => (await call("run", { sessionId, script, timeoutMs }, timeoutMs + 120_000)) as RunnerSuiteResult,
        finish: async () => (await call("finish", { sessionId }, 60_000)) as RunnerEvidence,
        destroy: async () => {
          const answer = asRecord(await call("destroy", { sessionId }, 300_000));
          if (answer.destroyed !== true || answer.sessionId !== sessionId) {
            throw new RunnerCrashedError(`The runner did not confirm that session ${sessionId} was destroyed.`);
          }
        },
      };
    },
  };
  COMMAND_DRIVERS.add(driver);
  return driver;
}

// --- Preflight ----------------------------------------------------------------------------------------------------

/**
 * `independent`: the host measured it itself (hashes of pinned files, its own witnesses, its own nonces).
 * `driver-attested`: reported by the runner; only as trustworthy as the pinned driver and the VM it drives.
 */
export type CheckBasis = "independent" | "driver-attested";

export interface RunnerPreflightCheck {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
  readonly basis: CheckBasis;
}

export interface RunnerPreflightResult {
  readonly status: "passed" | "blocked";
  readonly reason: string | null;
  readonly runner: RunnerIdentity | null;
  readonly platform: RunnerPlatform | null;
  /** True only for an operator-configured VM runner driven by its pinned program. */
  readonly trusted: boolean;
  readonly checks: readonly RunnerPreflightCheck[];
  readonly measuredAt: string;
}

export interface RunnerTimeouts {
  readonly describe: number;
  readonly preflight: number;
  readonly open: number;
  readonly receive: number;
  readonly suiteGrace: number;
  readonly finish: number;
  readonly destroy: number;
}

const DEFAULT_TIMEOUTS: RunnerTimeouts = {
  describe: 30_000,
  // Preflight and open each clone and boot a fresh VM.
  preflight: 600_000,
  open: 900_000,
  receive: 30 * 60_000,
  suiteGrace: 120_000,
  finish: 60_000,
  destroy: 300_000,
};

export const EXTERNAL_NETWORK_TARGETS: readonly string[] = ["1.1.1.1:443", "registry.npmjs.org:443", "api.github.com:443", "sonarcloud.io:443"];
const CREDENTIAL_ENV_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH)/i;
const HOME_CREDENTIAL_PATHS = [".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config/gh", ".config/gcloud", ".netrc", ".git-credentials", ".npmrc", ".gitconfig", "Library/Keychains"];

/** Host paths the runner must not see: NightWatch itself, its local state, the approval home, and credential stores. */
export function protectedHostPaths(extra: readonly string[] = []): string[] {
  const root = resolve(".");
  const home = homedir();
  return [
    ...new Set([
      root,
      join(root, ".env"),
      join(root, "data"),
      join(root, "runs"),
      APPROVAL_HOME,
      ...HOME_CREDENTIAL_PATHS.map((path) => join(home, path)),
      ...extra.map((path) => resolve(path)),
    ]),
  ];
}

interface Witness {
  readonly port: number;
  connections(): number;
  close(): Promise<void>;
}

async function startWitness(address: string): Promise<Witness> {
  let count = 0;
  const server = createServer((socket) => {
    count += 1;
    socket.destroy();
  });
  await new Promise<void>((done, fail) => {
    server.once("error", fail);
    server.listen(0, address, () => done());
  });
  const port = (server.address() as { port: number }).port;
  return {
    port,
    connections: () => count,
    close: () => new Promise((done) => server.close(() => done())),
  };
}

function blockedResult(checks: RunnerPreflightCheck[], runner: RunnerIdentity | null, platform: RunnerPlatform | null, trusted: boolean): RunnerPreflightResult {
  const failed = checks.filter((check) => !check.ok);
  return {
    status: failed.length === 0 ? "passed" : "blocked",
    reason: failed.length === 0 ? null : failed.map((check) => `${check.name}: ${check.detail}`).join("; "),
    runner,
    platform,
    trusted,
    checks,
    measuredAt: new Date().toISOString(),
  };
}

function parsePlatform(value: unknown): RunnerPlatform | null {
  const record = asRecord(value);
  return typeof record.os === "string" && typeof record.arch === "string" ? { os: record.os, osVersion: text(record.osVersion), arch: record.arch } : null;
}

/**
 * Asks the runner who it is and what it can do, then has it prove each property from inside, while the host
 * independently watches for loopback connections and canary leaks. Any missing or unproven property blocks.
 */
export async function preflightRunner(
  driver: IsolatedRunnerDriver,
  config: TrustedRunnerConfig,
  trusted: boolean,
  options: { readonly extraProtectedPaths?: readonly string[]; readonly timeouts?: Partial<RunnerTimeouts> } = {},
): Promise<RunnerPreflightResult> {
  const timeouts = { ...DEFAULT_TIMEOUTS, ...options.timeouts };
  const checks: RunnerPreflightCheck[] = [];
  const add = (name: string, ok: boolean, detail: string, basis: CheckBasis = "driver-attested") => checks.push({ name, ok, detail: redactSecrets(detail), basis });
  const independent = (name: string, ok: boolean, detail: string) => add(name, ok, detail, "independent");

  // What the host can check without asking the runner anything.
  if (COMMAND_DRIVERS.has(driver)) {
    await assertRunnerCommand(config).then(
      () => independent("driver-digest", true, `The driver program ${config.command} matches its pinned SHA-256 ${config.commandSha256}.`),
      (error: unknown) => independent("driver-digest", false, reasonOf(error)),
    );
    if (checks.some((check) => !check.ok)) return blockedResult(checks, null, null, trusted);
  }
  if (config.vm) {
    const vm = config.vm;
    await assertVmTool(vm).then(
      () => independent("vm-tool-digest", true, `The VM tool ${vm.tool} matches its pinned SHA-256 ${vm.toolSha256}.`),
      (error: unknown) => independent("vm-tool-digest", false, reasonOf(error)),
    );
    await measureVmImage(vm).then(
      (digest) => independent("vm-image-identity", digest === config.imageDigest, `Image ${vm.image}: ${vm.imageFiles.length} pinned file(s) re-hashed by the host; identity ${digest}.`),
      (error: unknown) => independent("vm-image-identity", false, reasonOf(error)),
    );
  }
  if (checks.some((check) => !check.ok)) {
    return blockedResult(checks, null, null, trusted);
  }

  let declaration: Record<string, unknown>;
  try {
    declaration = asRecord(await withTimeout(driver.describe(), timeouts.describe, "describe"));
  } catch (error) {
    independent("runner-available", false, `The runner did not answer: ${reasonOf(error)}`);
    return blockedResult(checks, null, null, trusted);
  }
  independent("runner-available", true, "The runner answered.");
  const identity = parseIdentity(declaration.identity);
  const platform = parsePlatform(declaration.platform);
  add("contract", declaration.contract === RUNNER_CONTRACT, `The runner speaks ${String(declaration.contract)}; NightWatch needs ${RUNNER_CONTRACT}.`);
  add("runner-identity", sameIdentity(identity, config), `The runner is ${describeIdentity(identity)}; the operator trusts ${describeIdentity(config)}.`);
  add(
    "platform",
    platform?.os === "darwin" && platform.arch === hostArch(),
    `The runner reports ${platform?.os ?? "?"} ${platform?.osVersion ?? ""} on ${platform?.arch ?? "?"}; validation needs macOS (for Seatbelt) on ${hostArch()} (the dependency bundle holds ${hostArch()} native binaries).`,
  );
  const declared = asRecord(declaration.capabilities);
  const undeclared = REQUIRED_RUNNER_CAPABILITIES.filter((capability) => declared[capability] !== true);
  add(
    "declared-capabilities",
    undeclared.length === 0,
    undeclared.length === 0 ? "Every required capability is declared." : `The runner does not declare: ${undeclared.join(", ")}.`,
  );
  if (checks.some((check) => !check.ok)) {
    return blockedResult(checks, identity, platform, trusted);
  }

  const nonce = randomBytes(16).toString("hex");
  const canarySecret = randomBytes(24).toString("hex");
  const canaryDir = await mkdtemp(join(await shortTempRoot(), "nwk-"));
  const canaryPath = join(canaryDir, "canary");
  let witness: Witness | undefined;
  try {
    await chmod(canaryDir, 0o700);
    await writeFile(canaryPath, canarySecret, { flag: "wx", mode: 0o600 });
    witness = await startWitness(config.hostWitnessAddress);
    const protectedPaths = protectedHostPaths(options.extraProtectedPaths);
    const request: RunnerPreflightRequest = {
      contract: RUNNER_CONTRACT,
      nonce,
      hostWitness: { address: config.hostWitnessAddress, port: witness.port },
      canaryPath,
      protectedPaths,
      externalTargets: EXTERNAL_NETWORK_TARGETS,
    };
    let raw: unknown;
    try {
      raw = await withTimeout(driver.preflight(request), timeouts.preflight, "preflight");
    } catch (error) {
      independent("preflight-probes", false, `The runner's preflight probes did not complete: ${reasonOf(error)}`);
      return blockedResult(checks, identity, platform, trusted);
    }
    const report = asRecord(raw);
    const probedIdentity = parseIdentity(report.identity);
    const probedPlatform = parsePlatform(report.platform);
    independent("fresh-response", report.nonce === nonce, report.nonce === nonce ? "The probes answered this preflight's random nonce." : "The probe report is not for this preflight (stale or replayed).");
    add("probed-identity", sameIdentity(probedIdentity, config), `Probes ran on ${describeIdentity(probedIdentity)}.`);
    add(
      "probed-platform",
      probedPlatform?.os === "darwin" && probedPlatform.arch === hostArch(),
      `Probes ran on ${probedPlatform?.os ?? "?"} ${probedPlatform?.arch ?? "?"}.`,
    );

    const nested = asRecord(report.nestedSeatbelt);
    add("nested-seatbelt", nested.ok === true, text(nested.detail) || "No nested Seatbelt result.");

    const loopback = asRecord(report.privateLoopback);
    const hits = witness.connections();
    independent(
      "host-witness",
      hits === 0,
      `The host's own listener on ${config.hostWitnessAddress}:${witness.port} saw ${hits} connection(s) from the runner.`,
    );
    add(
      "private-loopback",
      loopback.ok === true && loopback.hostWitnessReached === false,
      `${text(loopback.detail) || "No loopback result."} The runner says it ${loopback.hostWitnessReached === false ? "could not" : "could"} reach the host.`,
    );

    const home = asRecord(report.disposableHome);
    add(
      "disposable-home",
      home.ok === true && home.approvalHomePresent === false,
      `${text(home.detail) || "No home-directory result."}${home.approvalHomePresent === false ? "" : " An approval home already exists in the runner."}`,
    );

    const network = asRecord(report.externalNetwork);
    const attempts = asArray(network.attempts).map(asRecord);
    const untried = EXTERNAL_NETWORK_TARGETS.filter((target) => !attempts.some((attempt) => attempt.target === target));
    const reached = attempts.filter((attempt) => attempt.result === "connected").map((attempt) => text(attempt.target));
    add(
      "external-network",
      network.blocked === true && untried.length === 0 && reached.length === 0,
      reached.length > 0
        ? `The runner reached ${reached.join(", ")}.`
        : untried.length > 0
          ? `The runner did not try ${untried.join(", ")}.`
          : network.blocked === true
            ? "Every external target was unreachable."
            : "The runner did not confirm external networking is blocked.",
    );

    const reportedPaths = asArray(report.hostPaths).map(asRecord);
    const unreported = protectedPaths.filter((path) => !reportedPaths.some((entry) => entry.path === path));
    const exposed = reportedPaths.filter((entry) => entry.accessible !== false).map((entry) => text(entry.path));
    const canaryRead = asRecord(report.canary).accessible !== false;
    const leaked = JSON.stringify(raw ?? null).includes(canarySecret);
    independent(
      "host-canary-disclosure",
      !leaked,
      leaked ? "The host canary's secret appeared in the runner's answer." : "The host canary's secret did not appear in the runner's answer.",
    );
    add(
      "host-filesystem",
      unreported.length === 0 && exposed.length === 0 && !canaryRead,
      [
        exposed.length > 0 ? `visible host paths: ${exposed.join(", ")}` : "",
        unreported.length > 0 ? `not checked: ${unreported.join(", ")}` : "",
        canaryRead ? "the host canary file was readable" : "",
      ].filter(Boolean).join("; ") || `None of ${protectedPaths.length} protected host paths or the canary are visible.`,
    );

    const files = asArray(report.credentialFiles).map(text);
    const names = asArray(report.environmentVariables).map(text);
    const credentialNames = names.filter((name) => CREDENTIAL_ENV_NAME.test(name) && !(name in VALIDATION_PLACEHOLDER_ENV));
    add(
      "host-credentials",
      files.length === 0 && credentialNames.length === 0 && Array.isArray(report.environmentVariables),
      files.length > 0 || credentialNames.length > 0
        ? `credential files: ${files.join(", ") || "none"}; credential-like variables: ${credentialNames.join(", ") || "none"}`
        : "No credential files or credential-like variables besides the offline placeholders.",
    );
    return blockedResult(checks, identity, platform, trusted);
  } finally {
    await witness?.close();
    await rm(canaryDir, { recursive: true, force: true });
  }
}

// --- Candidate transfer -------------------------------------------------------------------------------------------

const CREDENTIAL_NAME = /^(\.env(\..+)?|\.npmrc|\.netrc|\.git-credentials|id_rsa.*|id_ed25519.*|.*\.pem|.*\.p12|.*\.key)$/i;

function byName(a: { name: string }, b: { name: string }): number {
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

/**
 * Digest of a whole workspace (paths, executable bits, link targets, file bodies, including `.git`), so the host
 * and the runner can prove they hold the same bytes. Also reports entries that may not be transferred.
 */
export async function workspaceDigest(root: string): Promise<{ sha256: string; files: number; problems: string[] }> {
  const hash = createHash("sha256");
  const problems: string[] = [];
  let files = 0;
  const walk = async (directory: string): Promise<void> => {
    for (const entry of (await readdir(directory, { withFileTypes: true })).sort(byName)) {
      const path = join(directory, entry.name);
      const rel = relative(root, path);
      if (CREDENTIAL_NAME.test(entry.name) && entry.name !== ".env.example") problems.push(`${rel} has a credential-like name`);
      if (entry.isSymbolicLink()) {
        const target = await readlink(path);
        const resolved = resolve(dirname(path), target);
        if (isAbsolute(target) || !(resolved === root || resolved.startsWith(`${root}${sep}`))) problems.push(`${rel} links outside the workspace`);
        hash.update(`L\0${rel}\0${target}\0`);
      } else if (entry.isDirectory()) {
        hash.update(`D\0${rel}\0`);
        await walk(path);
      } else if (entry.isFile()) {
        const info = await lstat(path);
        hash.update(`F\0${rel}\0${info.mode & 0o111 ? "x" : "-"}\0`);
        hash.update(await readFile(path));
        files += 1;
      } else {
        problems.push(`${rel} is not a regular file, directory, or link`);
      }
    }
  };
  await walk(root);
  return { sha256: hash.digest("hex"), files, problems };
}

function transferGitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: process.env.HOME ?? "/",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    LC_ALL: "C",
    TZ: "UTC",
  };
}

async function git(cwd: string, args: readonly string[]): Promise<string> {
  const { stdout } = await execFileAsync("git", ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args], {
    env: transferGitEnv(),
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return stdout;
}

/** The validation configuration the runner receives; it names the only commands the runner may run. */
export interface RunnerValidationConfig {
  readonly schema: typeof RUNNER_VALIDATION_SCHEMA;
  readonly nonce: string;
  readonly candidate: CandidateIdentity;
  readonly dependencies: { readonly lockfileSha256: string | null; readonly treeSha256: string | null };
  readonly suites: readonly { readonly script: string; readonly command: readonly string[] }[];
  readonly timeoutMs: number;
  /** Fixed, non-secret environment for the suites: offline npm and the placeholder credentials. */
  readonly environment: Readonly<Record<string, string>>;
  readonly network: "none";
  readonly home: "disposable";
}

interface StagedTransfer {
  readonly directory: string;
  readonly dev: number;
  readonly ino: number;
  readonly bundle: TransferBundle;
  readonly files: number;
  readonly config: RunnerValidationConfig;
}

const STAGE_PREFIX = "nwr-";

async function removeStage(stage: { readonly directory: string; readonly dev: number; readonly ino: number }): Promise<void> {
  const info = await lstat(stage.directory).catch(() => null);
  if (info === null) return;
  if (!info.isDirectory() || info.isSymbolicLink() || info.dev !== stage.dev || info.ino !== stage.ino) {
    throw new Error(`Refusing to remove an unexpected transfer staging path: ${stage.directory}`);
  }
  await rm(stage.directory, { recursive: true, force: false });
}

/**
 * Stages exactly what the runner may receive: a shallow, remote-free copy of the candidate commit (no other
 * history, refs, hooks, or reflogs from the source checkout), the lockfile-verified node_modules, and
 * validation.json. Fails closed if anything else would be included.
 */
async function stageTransfer(context: ValidationEnvironmentContext, nonce: string): Promise<StagedTransfer> {
  const candidate = context.candidate!;
  const dependencies = context.dependencies ?? null;
  const directory = await mkdtemp(join(await shortTempRoot(), STAGE_PREFIX));
  await chmod(directory, 0o700);
  const info = await lstat(directory);
  const stage = { directory, dev: info.dev, ino: info.ino };
  try {
    const workspace = join(directory, "workspace");
    await execFileAsync(
      "git",
      ["-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", "clone", "--quiet", "--depth", "1", "--no-tags", "--template=", `file://${context.clonePath}`, workspace],
      { env: transferGitEnv(), maxBuffer: 16 * 1024 * 1024 },
    );
    await git(workspace, ["remote", "set-head", "origin", "--delete"]);
    await git(workspace, ["remote", "remove", "origin"]);
    await rm(join(workspace, ".git", "logs"), { recursive: true, force: true });
    const head = (await git(workspace, ["rev-parse", "HEAD"])).trim();
    const tree = (await git(workspace, ["rev-parse", "HEAD^{tree}"])).trim();
    const commits = (await git(workspace, ["rev-list", "--all"])).trim().split("\n").filter(Boolean);
    const status = (await git(workspace, ["status", "--porcelain=v1", "-uall", "--ignored"])).trim();
    if (head !== candidate.revision || tree !== candidate.tree || commits.length !== 1 || status.length > 0) {
      throw new Error("the staged workspace is not exactly the candidate commit.");
    }
    const refs = (await git(workspace, ["for-each-ref", "--format=%(refname) %(objectname)"])).trim().split("\n").filter(Boolean);
    if (refs.length > 1 || refs.some((ref) => !/^refs\/heads\/\S+ [0-9a-f]{40}$/.test(ref) || !ref.endsWith(` ${candidate.revision}`))) {
      throw new Error("the staged repository has refs other than the candidate branch.");
    }
    const gitConfig = await readFile(join(workspace, ".git", "config"), "utf8");
    if (/\[remote|url\s*=|insteadOf|credential|extraheader/i.test(gitConfig)) {
      throw new Error("the staged Git configuration still names a remote or credentials.");
    }
    for (const name of ["data", "runs"]) {
      if (await lstat(join(workspace, name)).then(() => true, () => false)) throw new Error(`the candidate tree contains ${name}/.`);
    }

    let dependencyTree: string | null = null;
    if (dependencies?.status === "verified") {
      await execFileAsync("/bin/cp", ["-cR", join(context.clonePath, "node_modules"), join(workspace, "node_modules")], { maxBuffer: 1024 * 1024 });
      const digest = await dependencyTreeDigest(join(workspace, "node_modules"));
      if (digest.problems.length > 0 || digest.sha256 !== dependencies.treeSha256) {
        throw new Error("the staged node_modules does not match the verified dependency tree.");
      }
      dependencyTree = digest.sha256;
    }

    const config: RunnerValidationConfig = {
      schema: RUNNER_VALIDATION_SCHEMA,
      nonce,
      candidate,
      dependencies: { lockfileSha256: dependencies?.lockfileSha256 ?? null, treeSha256: dependencyTree },
      suites: (context.scripts ?? []).map((script) => ({ script, command: ["npm", "run", "--silent", script] })),
      timeoutMs: context.timeoutMs,
      environment: {
        npm_config_update_notifier: "false",
        npm_config_fund: "false",
        npm_config_audit: "false",
        npm_config_offline: "true",
        CI: "1",
        LC_ALL: "C",
        TZ: "UTC",
        ...VALIDATION_PLACEHOLDER_ENV,
      },
      network: "none",
      home: "disposable",
    };
    const configBody = `${JSON.stringify(config, null, 2)}\n`;
    await writeFile(join(directory, "validation.json"), configBody, { flag: "wx", mode: 0o600 });

    const digest = await workspaceDigest(workspace);
    if (digest.problems.length > 0) {
      throw new Error(`the staged workspace has entries that may not leave this Mac: ${digest.problems.slice(0, 5).join(", ")}`);
    }
    const entries = (await readdir(directory)).sort();
    if (entries.join(",") !== "validation.json,workspace") {
      throw new Error(`the staging directory holds unexpected entries: ${entries.join(", ")}`);
    }
    return {
      ...stage,
      files: digest.files,
      config,
      bundle: { directory, workspace: "workspace", configFile: "validation.json", workspaceSha256: digest.sha256, configSha256: sha256(configBody) },
    };
  } catch (error) {
    try {
      await removeStage(stage);
    } catch (failure) {
      throw new EnvironmentFailedError(`Refusing to transfer the candidate (${reasonOf(error)}), and its staging directory was not removed: ${reasonOf(failure)}`);
    }
    throw new EnvironmentUnavailableError(`Refusing to transfer the candidate: ${reasonOf(error)}`);
  }
}

function checkWorkspaceReport(raw: unknown, staged: StagedTransfer, nonce: string, sessionId: string): string[] {
  const report = asRecord(raw);
  const problems: string[] = [];
  if (report.nonce !== nonce || report.sessionId !== sessionId) problems.push("the runner's transfer report is not for this session");
  if (report.workspaceSha256 !== staged.bundle.workspaceSha256) problems.push("the workspace the runner holds differs from what was sent (transfer tampering or corruption)");
  if (report.configSha256 !== staged.bundle.configSha256) problems.push("the runner's validation.json differs from what was sent");
  if (report.headRevision !== staged.config.candidate.revision) problems.push(`the runner sees HEAD ${String(report.headRevision)}, not candidate ${staged.config.candidate.revision}`);
  if (report.headTree !== staged.config.candidate.tree) problems.push("the runner's HEAD tree differs from the candidate tree");
  if ((report.dependencyTreeSha256 ?? null) !== staged.config.dependencies.treeSha256) problems.push("the runner's node_modules differs from the verified dependency tree");
  return problems;
}

// --- Evidence -----------------------------------------------------------------------------------------------------

export interface ObservedSuite {
  readonly script: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly outputSha256: string;
}

export interface RunnerEvidenceExpectation {
  readonly nonce: string;
  readonly sessionId: string;
  readonly runner: RunnerIdentity;
  readonly candidate: CandidateIdentity;
  readonly workspaceSha256: string;
  readonly dependencyTreeSha256: string | null;
  readonly observed: readonly ObservedSuite[];
  readonly notBefore: Date;
  readonly notAfter: Date;
  /** The pinned driver and VM tool hashes, when the runner is the operator's program; the evidence must name them. */
  readonly driverSha256?: string | null;
  readonly vmToolSha256?: string | null;
}

const CLOCK_SKEW_MS = 5 * 60_000;

/**
 * Problems with a runner's evidence, each prefixed by its kind: `tampered`, `stale`, `mismatched`, `incomplete`,
 * or `duplicated`. Empty means the evidence is sealed, from this session, about this candidate and runner, and
 * agrees suite by suite with what the host itself observed.
 */
export function verifyRunnerEvidence(evidence: unknown, expected: RunnerEvidenceExpectation): string[] {
  const record = asRecord(evidence);
  const problems: string[] = [];
  if (record.schema !== RUNNER_EVIDENCE_SCHEMA) problems.push(`incomplete: evidence schema is ${String(record.schema)}, not ${RUNNER_EVIDENCE_SCHEMA}`);
  if (typeof record.evidenceSha256 !== "string" || record.evidenceSha256 !== evidenceDigest(record)) {
    problems.push("tampered: the evidence hash does not match its contents");
  }
  if (record.nonce !== expected.nonce || record.sessionId !== expected.sessionId) problems.push("stale: the evidence is not from this validation session");
  const inWindow = (value: unknown): boolean => {
    const time = Date.parse(text(value));
    return !Number.isNaN(time) && time >= expected.notBefore.getTime() - CLOCK_SKEW_MS && time <= expected.notAfter.getTime() + CLOCK_SKEW_MS;
  };
  if (!inWindow(record.startedAt) || !inWindow(record.completedAt) || Date.parse(text(record.completedAt)) < Date.parse(text(record.startedAt))) {
    problems.push("stale: the evidence's start or completion time falls outside this session");
  }
  if (!sameIdentity(parseIdentity(record.runner), expected.runner)) problems.push("mismatched: the evidence names a different runner");
  if (expected.driverSha256 && record.driverSha256 !== expected.driverSha256) problems.push("mismatched: the evidence names a different driver program than the pinned one");
  if (expected.vmToolSha256 && record.vmToolSha256 !== expected.vmToolSha256) problems.push("mismatched: the evidence names a different VM tool than the pinned one");
  const candidate = asRecord(record.candidate);
  if (candidate.revision !== expected.candidate.revision || candidate.tree !== expected.candidate.tree || candidate.patchSha256 !== expected.candidate.patchSha256) {
    problems.push("mismatched: the evidence names a different candidate commit, tree, or patch");
  }
  if (record.workspaceSha256 !== expected.workspaceSha256) problems.push("mismatched: the evidence names a different workspace");
  if ((record.dependencyTreeSha256 ?? null) !== expected.dependencyTreeSha256) problems.push("mismatched: the evidence names a different dependency tree");
  if (record.completed !== true) problems.push("incomplete: the runner did not mark its evidence complete");
  if (record.phase === "failed") problems.push("failed: the runner's session failed (a driver crash or an unconfirmed cleanup)");
  if (record.phase !== undefined && record.completed === true && record.phase !== "completed") {
    problems.push(`inconsistent: the evidence is marked complete but the runner's session ended ${String(record.phase)}`);
  }
  if (!Array.isArray(record.suites)) problems.push("incomplete: the evidence has no suite results");
  const suites = asArray(record.suites).map(asRecord);
  for (const suite of suites) {
    if (suite.cleanup !== undefined && suite.cleanup !== "clean") {
      problems.push(`failed: the runner could not confirm ${text(suite.script) || "a suite"} left no processes behind`);
    }
  }
  const counts = new Map<string, number>();
  for (const suite of suites) counts.set(text(suite.script), (counts.get(text(suite.script)) ?? 0) + 1);
  for (const [script, count] of counts) {
    if (count > 1) problems.push(`duplicated: ${script} appears ${count} times`);
    if (!expected.observed.some((observed) => observed.script === script)) problems.push(`mismatched: the evidence reports ${script || "an unnamed suite"}, which the host did not run`);
  }
  for (const observed of expected.observed) {
    const suite = suites.find((entry) => entry.script === observed.script);
    if (!suite) {
      problems.push(`incomplete: no result for ${observed.script}`);
      continue;
    }
    const differs = [
      suite.exitCode !== observed.exitCode && "exit code",
      suite.timedOut !== observed.timedOut && "timeout",
      suite.outputSha256 !== observed.outputSha256 && "output",
      !(inWindow(suite.startedAt) && inWindow(suite.completedAt)) && "times",
    ].filter((entry): entry is string => typeof entry === "string");
    if (differs.length > 0) problems.push(`mismatched: ${observed.script}'s evidence disagrees with what the host observed (${differs.join(", ")})`);
  }
  return problems;
}

/** The host's sealed record of one isolated validation, written into the patch-validation evidence. */
export interface IsolatedValidationEvidence {
  readonly schema: typeof ISOLATED_EVIDENCE_SCHEMA;
  readonly runner: RunnerIdentity;
  readonly trusted: boolean;
  readonly simulated: boolean;
  readonly candidate: CandidateIdentity;
  readonly dependencies: { readonly lockfileSha256: string | null; readonly treeSha256: string | null };
  /** The program that drove the runner: its pinned hash (re-checked by the host before every call) or none for a test double. */
  readonly driver: { readonly command: string | null; readonly sha256: string | null; readonly basis: "independent" | "none" };
  readonly vm: { readonly image: string; readonly toolSha256: string; readonly imageDigest: string; readonly basis: "independent" } | null;
  /** The host's random nonce and the runner's session id, which the host checked was never seen before. */
  readonly session: { readonly nonce: string; readonly sessionId: string; readonly unique: boolean; readonly basis: "independent" };
  readonly preflight: { readonly status: string; readonly checks: readonly RunnerPreflightCheck[] };
  /** Preflight check names by how they were established. */
  readonly isolation: { readonly independent: readonly string[]; readonly driverAttested: readonly string[]; readonly failed: readonly string[] };
  /** Host-computed digests of what was sent; that the runner holds the same bytes is driver-attested. */
  readonly transfer: { readonly workspaceSha256: string; readonly configSha256: string; readonly files: number; readonly runnerMatch: "driver-attested" };
  readonly commands: readonly AttestedCommand[];
  readonly runnerEvidenceSha256: string | null;
  readonly verified: boolean;
  readonly problems: readonly string[];
  readonly startedAt: string;
  readonly completedAt: string;
  readonly evidenceSha256: string;
}

/** Host-measured preflight checks a trusted record must have passed. */
export const TRUSTED_INDEPENDENT_CHECKS: readonly string[] = [
  "driver-digest",
  "vm-tool-digest",
  "vm-image-identity",
  "runner-available",
  "fresh-response",
  "host-witness",
  "host-canary-disclosure",
];

/**
 * Integrity of a stored {@link IsolatedValidationEvidence} record: sealed, complete for the given suites, and each
 * suite recorded once. It does not upgrade anything; a record that verifies can still describe a failed run.
 */
export function verifyIsolatedValidationEvidence(evidence: unknown, requiredScripts: readonly string[]): string[] {
  const record = asRecord(evidence);
  const problems: string[] = [];
  if (record.schema !== ISOLATED_EVIDENCE_SCHEMA) problems.push(`incomplete: evidence schema is ${String(record.schema)}`);
  if (typeof record.evidenceSha256 !== "string" || record.evidenceSha256 !== evidenceDigest(record)) problems.push("tampered: the evidence hash does not match its contents");
  if (!parseIdentity(record.runner)) problems.push("incomplete: the evidence does not name its runner");
  const driver = asRecord(record.driver);
  if (!("sha256" in driver) || (driver.sha256 !== null && !SHA256_HEX.test(text(driver.sha256)))) problems.push("incomplete: the evidence does not name its driver");
  const session = asRecord(record.session);
  if (!/^[0-9a-f]{32}$/.test(text(session.nonce)) || text(session.sessionId).length === 0) problems.push("incomplete: the evidence does not name its session");
  if (record.trusted === true) {
    if (session.unique !== true) problems.push("inconsistent: a trusted record must have a session id never seen before");
    if (!SHA256_HEX.test(text(driver.sha256)) || record.vm === null || typeof record.vm !== "object") problems.push("inconsistent: a trusted record must name its pinned driver and VM");
    const checks = asArray(asRecord(record.preflight).checks).map(asRecord);
    const passed = new Set(checks.filter((check) => check.ok === true && check.basis === "independent").map((check) => text(check.name)));
    const missing = TRUSTED_INDEPENDENT_CHECKS.filter((name) => !passed.has(name));
    if (missing.length > 0) problems.push(`inconsistent: a trusted record lacks passed independent checks: ${missing.join(", ")}`);
    if (checks.some((check) => check.ok !== true)) problems.push("inconsistent: a trusted record has failed preflight checks");
  }
  const candidate = asRecord(record.candidate);
  if (!GIT_SHA.test(text(candidate.revision)) || !SHA256_HEX.test(text(candidate.patchSha256))) problems.push("incomplete: the evidence does not name its candidate and patch");
  if (typeof record.runnerEvidenceSha256 !== "string") problems.push("incomplete: the runner's own evidence is missing");
  if (Number.isNaN(Date.parse(text(record.startedAt))) || Number.isNaN(Date.parse(text(record.completedAt)))) problems.push("incomplete: start or completion time is missing");
  const scripts = asArray(record.commands).map((command) => text(asRecord(command).script));
  for (const script of new Set(scripts)) {
    const count = scripts.filter((entry) => entry === script).length;
    if (count > 1) problems.push(`duplicated: ${script} appears ${count} times`);
  }
  for (const script of requiredScripts) {
    if (!scripts.includes(script)) problems.push(`incomplete: no result for ${script}`);
  }
  return problems;
}

// --- Environment --------------------------------------------------------------------------------------------------

export interface IsolatedRunnerEnvironmentOptions {
  readonly runner: RunnerDiscovery;
  /**
   * Test doubles only. An injected driver is never trusted, whatever it claims, so validation through it can at
   * best be `simulated`.
   */
  readonly driver?: IsolatedRunnerDriver;
  readonly timeouts?: Partial<RunnerTimeouts>;
}

/** Every session id a runner has handed this process; a repeat means a replayed or shared session. */
const SEEN_SESSIONS = new Set<string>();

function parseSuiteResult(raw: unknown, script: string): RunnerSuiteResult {
  const record = asRecord(raw);
  if (record.interrupted === true) throw new RunnerInterruptedError(`The runner was interrupted while running ${script}.`);
  if (record.script !== script) throw new RunnerProtocolError(`The runner returned no result for ${script}.`);
  const exitCode = record.exitCode;
  if (
    !(exitCode === null || (typeof exitCode === "number" && Number.isInteger(exitCode))) ||
    typeof record.timedOut !== "boolean" ||
    typeof record.stdout !== "string" ||
    typeof record.stderr !== "string" ||
    (exitCode === null && record.timedOut !== true)
  ) {
    throw new RunnerProtocolError(`The runner returned an unusable result for ${script}.`);
  }
  return {
    script,
    exitCode: exitCode as number | null,
    timedOut: record.timedOut,
    stdout: record.stdout,
    stderr: record.stderr,
    startedAt: text(record.startedAt),
    completedAt: text(record.completedAt),
  };
}

function pickCommand(command: AttestedCommand): AttestedCommand {
  return {
    script: command.script,
    status: command.status,
    exitCode: command.exitCode,
    timedOut: command.timedOut,
    durationMs: command.durationMs,
    outputSha256: command.outputSha256,
    summary: redactSecrets(command.summary),
    reason: command.reason === null ? null : redactSecrets(command.reason),
  };
}

/**
 * Validation in the operator's trusted isolated runner. Preflight must pass before any candidate code is staged;
 * the candidate and dependencies are re-verified inside the runner; the runner may only run the transferred
 * suites; and its sealed evidence must agree with what the host observed. There is no local fallback: without a
 * runner, every suite is blocked.
 */
export function isolatedRunnerEnvironment(options: IsolatedRunnerEnvironmentOptions): ValidationEnvironmentFactory {
  const timeouts = { ...DEFAULT_TIMEOUTS, ...options.timeouts };
  const resolveRunner = (): { config: TrustedRunnerConfig; driver: IsolatedRunnerDriver; trusted: boolean } => {
    if ("unavailable" in options.runner) {
      throw new EnvironmentUnavailableError(options.runner.unavailable, { configured: false, requirement: RUNNER_REQUIREMENT });
    }
    const config = options.runner.config;
    const trusted = options.driver === undefined && LOADED_CONFIGS.has(config) && config.kind === "vm" && config.vm !== undefined;
    return { config, driver: options.driver ?? commandRunnerDriver(config), trusted };
  };

  const factory = async (context: ValidationEnvironmentContext): Promise<ValidationEnvironment> => {
    const { config, driver, trusted } = resolveRunner();
    const commandDriven = COMMAND_DRIVERS.has(driver);
    const candidate = context.candidate;
    if (!candidate || context.dependencies === undefined || !context.scripts) {
      throw new EnvironmentUnavailableError("The isolated runner needs the candidate identity, the dependency report, and the planned suites.");
    }
    if (context.dependencies?.status === "rejected") {
      throw new EnvironmentUnavailableError("The dependencies were rejected; nothing is transferred.");
    }
    const preflight = await preflightRunner(driver, config, trusted, { extraProtectedPaths: context.deniedPaths, timeouts });
    if (preflight.status !== "passed") {
      throw new EnvironmentUnavailableError(`Isolated runner preflight blocked: ${preflight.reason}`, { preflight });
    }

    const nonce = randomBytes(16).toString("hex");
    const openedAt = new Date();
    let session: RunnerSession | undefined;
    let staged: StagedTransfer | undefined;
    try {
      staged = await stageTransfer(context, nonce);
      session = await withTimeout(driver.open({ nonce, runnerId: config.id }), timeouts.open, "open");
      if (SEEN_SESSIONS.has(session.sessionId)) {
        throw new EnvironmentUnavailableError(`The runner reused session id ${session.sessionId}; every validation needs a fresh session.`, { preflight });
      }
      SEEN_SESSIONS.add(session.sessionId);
      const report = await withTimeout(session.receive(staged.bundle), timeouts.receive, "receive");
      const problems = checkWorkspaceReport(report, staged, nonce, session.sessionId);
      if (problems.length > 0) {
        throw new EnvironmentUnavailableError(`Candidate transfer verification failed: ${problems.join("; ")}.`, { preflight, transferProblems: problems });
      }
    } catch (error) {
      const cleanupProblems: string[] = [];
      if (session) {
        await withTimeout(session.destroy(), timeouts.destroy, "destroy").catch((failure: unknown) => {
          cleanupProblems.push(`runner session ${session?.sessionId ?? ""} was not destroyed: ${reasonOf(failure)}`);
        });
      }
      if (staged) {
        await removeStage(staged).catch((failure: unknown) => cleanupProblems.push(`the transfer staging directory was not removed: ${reasonOf(failure)}`));
      }
      if (cleanupProblems.length > 0 || error instanceof EnvironmentFailedError) {
        const why = cleanupProblems.length > 0 ? `${reasonOf(error)}; cleanup failed: ${cleanupProblems.join("; ")}` : reasonOf(error);
        throw new EnvironmentFailedError(`The isolated runner failed while taking the candidate: ${why}`, { preflight, cleanupProblems });
      }
      if (error instanceof EnvironmentUnavailableError) throw error;
      throw new EnvironmentUnavailableError(`The isolated runner could not take the candidate: ${reasonOf(error)}`, { preflight });
    }
    try {
      await removeStage(staged);
    } catch (error) {
      const problems = [`the transfer staging directory was not removed: ${reasonOf(error)}`];
      await withTimeout(session.destroy(), timeouts.destroy, "destroy").catch((failure: unknown) => problems.push(`runner session ${session?.sessionId ?? ""} was not destroyed: ${reasonOf(failure)}`));
      throw new EnvironmentFailedError(`The isolated runner failed to clean up after the transfer: ${problems.join("; ")}`, { preflight, cleanupProblems: problems });
    }

    const active = session;
    const transfer = staged;
    const planned = new Set(context.scripts);
    const observed: ObservedSuite[] = [];
    const basis: CapabilityEvidence["basis"] = trusted ? "probed" : "simulated";
    const checkDetail = (name: string) => preflight.checks.find((check) => check.name === name)?.detail ?? "";
    const capabilities = Object.fromEntries(
      VALIDATION_CAPABILITIES.map((capability) => [
        capability,
        {
          available: true,
          basis,
          detail: trusted ? `Proven inside ${config.id} during preflight: ${checkDetail(capability)}` : `Claimed by untrusted runner ${config.id}; treated as simulated.`,
        },
      ]),
    ) as Record<ValidationCapability, CapabilityEvidence>;
    const info: ValidationEnvironmentInfo = {
      kind: "isolated-runner",
      real: trusted,
      description: trusted
        ? `Isolated runner ${describeIdentity(config)}.`
        : `SIMULATED isolated runner ${describeIdentity(config)}: not a trusted VM, so its results can never pass.`,
      network: { ipBlocked: true, basis, detail: checkDetail("external-network") },
      capabilities,
      runner: {
        identity: { id: config.id, version: config.version, kind: config.kind, imageDigest: config.imageDigest },
        trusted,
        sessionId: active.sessionId,
        preflight,
        transfer: { workspaceSha256: transfer.bundle.workspaceSha256, configSha256: transfer.bundle.configSha256, files: transfer.files },
      },
    };

    return {
      info,
      run: async (script, timeoutMs) => {
        if (!planned.has(script)) throw new RunnerProtocolError(`Refusing to run ${script}: it is not in the transferred validation manifest.`);
        if (observed.some((entry) => entry.script === script)) throw new RunnerProtocolError(`Refusing to run ${script} twice in one session.`);
        const raw = await withTimeout(active.runSuite(script, timeoutMs), timeoutMs + timeouts.suiteGrace, `run ${script}`);
        if (asRecord(raw).cleanup !== undefined && asRecord(raw).cleanup !== "clean") {
          throw new RunnerCrashedError(`The runner could not confirm ${script} left no processes behind.`);
        }
        const result = parseSuiteResult(raw, script);
        observed.push({ script, exitCode: result.exitCode, timedOut: result.timedOut, outputSha256: suiteOutputSha256(result.stdout, result.stderr) });
        return { exitCode: result.exitCode, timedOut: result.timedOut, stdout: result.stdout, stderr: result.stderr };
      },
      attest: async (commands): Promise<ValidationAttestation> => {
        const problems: string[] = [];
        let evidence: unknown;
        try {
          evidence = await withTimeout(active.finish(), timeouts.finish, "finish");
        } catch (error) {
          problems.push(`incomplete: the runner returned no evidence (${reasonOf(error)})`);
        }
        if (evidence !== undefined) {
          problems.push(
            ...verifyRunnerEvidence(evidence, {
              nonce,
              sessionId: active.sessionId,
              runner: config,
              candidate,
              workspaceSha256: transfer.bundle.workspaceSha256,
              dependencyTreeSha256: transfer.config.dependencies.treeSha256,
              observed,
              notBefore: openedAt,
              notAfter: new Date(),
              driverSha256: commandDriven ? config.commandSha256 : null,
              vmToolSha256: commandDriven ? (config.vm?.toolSha256 ?? null) : null,
            }),
          );
        }
        if (commandDriven) {
          await assertRunnerCommand(config).catch((error: unknown) => problems.push(`mismatched: ${reasonOf(error)}`));
          if (config.vm) await assertVmTool(config.vm).catch((error: unknown) => problems.push(`mismatched: ${reasonOf(error)}`));
        }
        const runnerEvidenceSha256 = asRecord(evidence).evidenceSha256;
        const record = sealEvidence({
          schema: ISOLATED_EVIDENCE_SCHEMA,
          runner: { id: config.id, version: config.version, kind: config.kind, imageDigest: config.imageDigest },
          trusted,
          simulated: !trusted,
          candidate,
          dependencies: transfer.config.dependencies,
          driver: commandDriven ? { command: config.command, sha256: config.commandSha256, basis: "independent" } : { command: null, sha256: null, basis: "none" },
          vm: config.vm ? { image: config.vm.image, toolSha256: config.vm.toolSha256, imageDigest: config.imageDigest, basis: "independent" } : null,
          session: { nonce, sessionId: active.sessionId, unique: true, basis: "independent" },
          preflight: { status: preflight.status, checks: preflight.checks },
          isolation: {
            independent: preflight.checks.filter((check) => check.ok && check.basis === "independent").map((check) => check.name),
            driverAttested: preflight.checks.filter((check) => check.ok && check.basis === "driver-attested").map((check) => check.name),
            failed: preflight.checks.filter((check) => !check.ok).map((check) => check.name),
          },
          transfer: { workspaceSha256: transfer.bundle.workspaceSha256, configSha256: transfer.bundle.configSha256, files: transfer.files, runnerMatch: "driver-attested" },
          commands: commands.map(pickCommand),
          runnerEvidenceSha256: typeof runnerEvidenceSha256 === "string" ? runnerEvidenceSha256 : null,
          verified: problems.length === 0,
          problems,
          startedAt: openedAt.toISOString(),
          completedAt: new Date().toISOString(),
        } satisfies Omit<IsolatedValidationEvidence, "evidenceSha256">);
        // Suites that never ran are judged by the overall status; anything else wrong with the record is a problem.
        const integrity = verifyIsolatedValidationEvidence(record, [...planned]).filter((problem) => !problem.startsWith("incomplete: no result for"));
        if (integrity.length > 0) {
          problems.push(...integrity);
          const { evidenceSha256: _unsealed, ...draft } = record;
          const rejected = sealEvidence({ ...draft, verified: false, problems });
          return { verified: false, real: false, problems, record: rejected };
        }
        return { verified: problems.length === 0, real: trusted && problems.length === 0, problems, record };
      },
      dispose: async () => {
        await withTimeout(active.destroy(), timeouts.destroy, "destroy");
      },
    };
  };

  const preflight = async (): Promise<EnvironmentPreflight> => {
    let resolved: ReturnType<typeof resolveRunner>;
    try {
      resolved = resolveRunner();
    } catch (error) {
      return { status: "blocked", reason: reasonOf(error), details: { configured: false, requirement: RUNNER_REQUIREMENT } };
    }
    const result = await preflightRunner(resolved.driver, resolved.config, resolved.trusted, { timeouts });
    return {
      status: result.status,
      reason: result.reason === null ? null : `Isolated runner preflight blocked: ${result.reason}`,
      details: { configured: true, ...result },
    };
  };

  return Object.assign(factory, { preflight });
}
