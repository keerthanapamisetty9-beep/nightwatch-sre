import { chmod, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import {
  LocalSandbox,
  MACOS_SEATBELT_EXECUTABLE,
  canonicalizeForPolicy,
  resolveSandboxShellConfinement,
  type LocalSandboxPolicy,
  type SandboxConfinementReport,
  type SandboxShellConfinement,
  type SandboxShellConfinementInput,
} from "@future-agi/omega-core";

export const APPROVAL_HOME = join(homedir(), ".config", "nightwatch-sre");
export const DEFAULT_APPROVAL_STORE = join(APPROVAL_HOME, "approvals");
export const DEFAULT_APPROVAL_KEY_PATH = join(APPROVAL_HOME, "approval-hmac.key");
export const TIRION_HOME = join(homedir(), ".tirion");
export const TIRION_CONFIG_HOME = join(homedir(), ".config", "tirion");
/**
 * Tirion locks a per-workspace lease file here before every file edit. Only this leaf is writable; the rest of
 * ~/Library/Application Support stays outside the sandbox's write set.
 */
export const TIRION_FILE_MUTATION_LEASES = join(homedir(), "Library", "Application Support", "Tirion", "runtime", "file-mutation-leases-v1");

export const TIRION_EXTRA_WRITABLE_PATHS = [TIRION_HOME, TIRION_CONFIG_HOME, TIRION_FILE_MUTATION_LEASES] as const;

export function repoEnvPath(root = resolve(".")): string {
  return resolve(root, ".env");
}

export function repoEnvProtectedPaths(root = resolve(".")): readonly string[] {
  const lexical = repoEnvPath(root);
  const canonical = canonicalizeForPolicy(lexical);
  return lexical === canonical ? [lexical] : [lexical, canonical];
}

export interface TirionSandboxOptions {
  readonly root?: string;
  readonly timeoutMs?: number;
  readonly commandAllowlist?: readonly string[];
  /** One per-run directory Tirion may write its result file into; it must sit outside every protected tree. */
  readonly outputDirectory?: string;
}

function pathWithin(candidate: string, parent: string): boolean {
  return candidate === parent || candidate.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`);
}

function pathsOverlap(left: string, right: string): boolean {
  const leftPaths = [resolve(left), canonicalizeForPolicy(resolve(left))];
  const rightPaths = [resolve(right), canonicalizeForPolicy(resolve(right))];
  return leftPaths.some((a) => rightPaths.some((b) => pathWithin(a, b) || pathWithin(b, a)));
}

export function assertTirionOutputDirectory(outputDirectory: string, root: string): string {
  if (!isAbsolute(outputDirectory)) {
    throw new Error("Tirion sandbox refused: the output directory must be an absolute path.");
  }
  const directory = resolve(outputDirectory);
  if (directory === resolve(sep)) {
    throw new Error("Tirion sandbox refused: the output directory cannot be the filesystem root.");
  }
  for (const entry of [resolve(root), resolve("."), APPROVAL_HOME, ...TIRION_EXTRA_WRITABLE_PATHS]) {
    if (pathsOverlap(directory, entry)) {
      throw new Error(`Tirion sandbox refused: the output directory overlaps a protected path (${entry}).`);
    }
  }
  if (pathWithin(homedir(), directory)) {
    throw new Error("Tirion sandbox refused: the output directory cannot contain the home directory.");
  }
  return directory;
}

function tirionWritablePaths(options: TirionSandboxOptions): string[] {
  const paths: string[] = [...TIRION_EXTRA_WRITABLE_PATHS];
  if (options.outputDirectory !== undefined) {
    paths.push(assertTirionOutputDirectory(options.outputDirectory, resolve(options.root ?? ".")));
  }
  return paths;
}

export function tirionSandboxPolicy(options: TirionSandboxOptions = {}): LocalSandboxPolicy {
  return {
    mode: "local",
    root: resolve(options.root ?? "."),
    network: "full",
    inheritEnv: false,
    confineShell: "required",
    extraWritablePaths: tirionWritablePaths(options),
    commandAllowlist: [...(options.commandAllowlist ?? ["tirion"])],
    timeoutMs: options.timeoutMs,
    antiLeak: {
      forbiddenPaths: [APPROVAL_HOME, repoEnvPath(options.root ?? ".")],
    },
  };
}

export async function ensureApprovalHome(): Promise<void> {
  await mkdir(APPROVAL_HOME, { recursive: true, mode: 0o700 });
  await chmod(APPROVAL_HOME, 0o700);
}

function confinementInput(policy: LocalSandboxPolicy): Parameters<typeof resolveSandboxShellConfinement>[0] {
  return {
    root: resolve(policy.root ?? "."),
    mode: "required",
    extraWritablePaths: [...(policy.extraWritablePaths ?? TIRION_EXTRA_WRITABLE_PATHS)],
    protectedPaths: [APPROVAL_HOME, repoEnvPath(policy.root ?? ".")],
  };
}

function seatbeltLiteral(path: string): string {
  return `(literal "${path.replace(/\\/g, "\\\\").replace(/"/g, "\\\"")}")`;
}

export function denyRepoEnvReads(plan: SandboxShellConfinement, root: string): SandboxShellConfinement {
  if (!plan.active || plan.profile === undefined) {
    return plan;
  }
  const deny = [
    "(deny file-read-data",
    ...repoEnvProtectedPaths(root).map((entry) => `  ${seatbeltLiteral(entry)}`),
    ")",
  ].join("\n");
  if (plan.profile.includes(deny)) {
    return plan;
  }
  // Omega classifies <root>/.env as toolchain-readable. Last-match Seatbelt deny
  // keeps Tirion from reading credential contents while the parent can still load them.
  return {
    ...plan,
    profile: `${plan.profile}\n${deny}`,
  };
}

export function describeTirionKernelPlan(policy: LocalSandboxPolicy = tirionSandboxPolicy()): SandboxShellConfinement {
  const root = resolve(policy.root ?? ".");
  return denyRepoEnvReads(resolveSandboxShellConfinement(confinementInput(policy)), root);
}

class TirionLocalSandbox extends LocalSandbox {
  protected override planShellConfinement(input: SandboxShellConfinementInput): SandboxShellConfinement {
    return denyRepoEnvReads(super.planShellConfinement(input), resolve(input.root));
  }
}

function secretPathCovered(secretPaths: readonly string[], target: string): boolean {
  const lexical = resolve(target);
  const canonical = canonicalizeForPolicy(lexical);
  return secretPaths.includes(lexical) || secretPaths.includes(canonical);
}

function profileDeniesApprovalHome(profile: string): boolean {
  const lexical = resolve(APPROVAL_HOME);
  const canonical = canonicalizeForPolicy(lexical);
  const denyBlock = profile.includes("(deny file-read-data file-write*");
  const named =
    profile.includes(`(subpath "${lexical}")`) || profile.includes(`(subpath "${canonical}")`);
  return denyBlock && named;
}

export function assertTirionKernelPlan(plan: SandboxShellConfinement, root = resolve(".")): void {
  if (plan.requested !== "required") {
    throw new Error("Tirion sandbox refused: confineShell is not required.");
  }
  if (!plan.active || plan.mechanism !== "macos-seatbelt" || plan.profile === undefined) {
    throw new Error(
      `Tirion sandbox refused: macos-seatbelt could not be established (${plan.inactiveReason ?? "unknown reason"}). Tirion will not run unsandboxed.`,
    );
  }
  const secrets = plan.kernelRules?.secretPaths ?? [];
  if (!secretPathCovered(secrets, APPROVAL_HOME)) {
    throw new Error("Tirion sandbox refused: generated kernel rules do not treat the approval home as a secret path.");
  }
  if (!profileDeniesApprovalHome(plan.profile)) {
    throw new Error("Tirion sandbox refused: generated Seatbelt profile does not deny reads and writes of the approval home.");
  }
  if (!profileDeniesRepoEnvReads(plan.profile, root)) {
    throw new Error("Tirion sandbox refused: Seatbelt profile does not deny reads of the repository .env file.");
  }
}

function profileDeniesRepoEnvReads(profile: string, root: string): boolean {
  return repoEnvProtectedPaths(root).every((entry) => profile.includes(seatbeltLiteral(entry)))
    && profile.includes("(deny file-read-data");
}

export function assertTirionConfinement(sandbox: LocalSandbox): SandboxConfinementReport {
  const report = sandbox.describeConfinement();
  if (report.shell.requested !== "required") {
    throw new Error("Tirion sandbox refused: confineShell is not required.");
  }
  if (report.shell.mechanism !== "macos-seatbelt" || report.shell.writeConfinement !== "enforced") {
    throw new Error(
      `Tirion sandbox refused: macos-seatbelt is not enforcing confinement (${report.shell.reason ?? report.summary}). Tirion will not run unsandboxed.`,
    );
  }
  if (report.shell.policyEnforcement !== "kernel-and-text-guard") {
    throw new Error("Tirion sandbox refused: protected approval paths are not kernel-enforced.");
  }
  const secrets = report.shell.kernelRules?.secretPaths ?? [];
  if (!secretPathCovered(secrets, APPROVAL_HOME)) {
    throw new Error("Tirion sandbox refused: confinement report kernel rules omit the approval home.");
  }
  const plan = describeTirionKernelPlan(tirionSandboxPolicy({ root: report.root }));
  assertTirionKernelPlan(plan, report.root);
  return report;
}

export async function createTirionSandbox(options: TirionSandboxOptions = {}): Promise<LocalSandbox> {
  if (process.platform !== "darwin") {
    throw new Error("Tirion sandbox refused: macos-seatbelt is required on this worker, and this host is not macOS.");
  }
  await ensureApprovalHome();
  const policy = tirionSandboxPolicy(options);
  const plan = describeTirionKernelPlan(policy);
  assertTirionKernelPlan(plan, resolve(options.root ?? "."));
  const sandbox = new TirionLocalSandbox(policy);
  assertTirionConfinement(sandbox);
  return sandbox;
}

export interface TirionCodingSandboxOptions extends TirionSandboxOptions {
  /** Trees Tirion may neither read nor write, such as the source checkout and the NightWatch data/runs. */
  readonly deniedPaths: readonly string[];
  /** Trees inside the worktree that Tirion may read but never write, such as its `.git` directory. */
  readonly readOnlyPaths: readonly string[];
}

function policyPathVariants(paths: readonly string[]): string[] {
  return [...new Set(paths.flatMap((path) => [resolve(path), canonicalizeForPolicy(resolve(path))]))];
}

function seatbeltSubpath(path: string): string {
  return `(subpath "${path.replace(/\\/g, "\\\\").replace(/"/g, "\\\"")}")`;
}

function codingDenyBlocks(deniedPaths: readonly string[], readOnlyPaths: readonly string[]): string[] {
  const blocks: string[] = [];
  if (deniedPaths.length > 0) {
    blocks.push(["(deny file-read-data file-write*", ...policyPathVariants(deniedPaths).map((p) => `  ${seatbeltSubpath(p)}`), ")"].join("\n"));
  }
  if (readOnlyPaths.length > 0) {
    blocks.push(["(deny file-write*", ...policyPathVariants(readOnlyPaths).map((p) => `  ${seatbeltSubpath(p)}`), ")"].join("\n"));
  }
  return blocks;
}

function assertCodingPaths(options: TirionCodingSandboxOptions): void {
  const root = resolve(options.root ?? ".");
  for (const denied of options.deniedPaths) {
    if (!isAbsolute(denied)) {
      throw new Error("Tirion coding sandbox refused: denied paths must be absolute.");
    }
    if (pathsOverlap(denied, root)) {
      throw new Error(`Tirion coding sandbox refused: the worktree overlaps a denied path (${denied}).`);
    }
    if (options.outputDirectory !== undefined && pathsOverlap(denied, options.outputDirectory)) {
      throw new Error(`Tirion coding sandbox refused: the output directory overlaps a denied path (${denied}).`);
    }
  }
  for (const readOnly of options.readOnlyPaths) {
    const resolved = resolve(readOnly);
    if (!isAbsolute(readOnly) || resolved === root || !pathWithin(resolved, root)) {
      throw new Error("Tirion coding sandbox refused: read-only paths must be absolute paths strictly inside the worktree.");
    }
  }
}

/** The Tirion plan plus last-match Seatbelt denies for the coding worker's protected and read-only trees. */
export function denyCodingPaths(
  plan: SandboxShellConfinement,
  root: string,
  deniedPaths: readonly string[],
  readOnlyPaths: readonly string[],
): SandboxShellConfinement {
  const base = denyRepoEnvReads(plan, root);
  if (!base.active || base.profile === undefined) {
    return base;
  }
  const missing = codingDenyBlocks(deniedPaths, readOnlyPaths).filter((block) => !base.profile!.includes(block));
  return missing.length === 0 ? base : { ...base, profile: [base.profile, ...missing].join("\n") };
}

export function describeTirionCodingPlan(options: TirionCodingSandboxOptions): SandboxShellConfinement {
  const policy = tirionSandboxPolicy(options);
  return denyCodingPaths(
    resolveSandboxShellConfinement(confinementInput(policy)),
    resolve(policy.root ?? "."),
    options.deniedPaths,
    options.readOnlyPaths,
  );
}

export function assertTirionCodingPlan(plan: SandboxShellConfinement, options: TirionCodingSandboxOptions): void {
  assertTirionKernelPlan(plan, resolve(options.root ?? "."));
  for (const block of codingDenyBlocks(options.deniedPaths, options.readOnlyPaths)) {
    if (!plan.profile!.includes(block)) {
      throw new Error("Tirion coding sandbox refused: Seatbelt profile does not deny the protected or read-only paths.");
    }
  }
}

// LocalSandbox plans confinement inside its constructor, before subclass fields exist, so the paths are closed over.
function tirionCodingSandboxClass(deniedPaths: readonly string[], readOnlyPaths: readonly string[]): typeof LocalSandbox {
  return class TirionCodingLocalSandbox extends LocalSandbox {
    protected override planShellConfinement(input: SandboxShellConfinementInput): SandboxShellConfinement {
      return denyCodingPaths(super.planShellConfinement(input), resolve(input.root), deniedPaths, readOnlyPaths);
    }
  };
}

/**
 * The Tirion sandbox for build-mode runs: the same Seatbelt, env, and approval-home protections as the plan
 * worker, plus kernel denies for the source checkout and NightWatch data and a read-only worktree `.git`.
 */
export async function createTirionCodingSandbox(options: TirionCodingSandboxOptions): Promise<LocalSandbox> {
  if (process.platform !== "darwin") {
    throw new Error("Tirion sandbox refused: macos-seatbelt is required on this worker, and this host is not macOS.");
  }
  if (options.root === undefined) {
    throw new Error("Tirion coding sandbox refused: an explicit worktree root is required.");
  }
  assertCodingPaths(options);
  await ensureApprovalHome();
  // Seatbelt grants writes inside the lease directory only, so Tirion cannot create it from within the sandbox.
  await mkdir(TIRION_FILE_MUTATION_LEASES, { recursive: true, mode: 0o700 });
  const policy = tirionSandboxPolicy(options);
  const codingPolicy: LocalSandboxPolicy = {
    ...policy,
    antiLeak: {
      ...policy.antiLeak,
      forbiddenPaths: [...(policy.antiLeak?.forbiddenPaths ?? []), ...options.deniedPaths],
    },
  };
  assertTirionCodingPlan(describeTirionCodingPlan(options), options);
  const CodingSandbox = tirionCodingSandboxClass([...options.deniedPaths], [...options.readOnlyPaths]);
  const sandbox = new CodingSandbox(codingPolicy);
  assertTirionConfinement(sandbox);
  return sandbox;
}

export interface ValidationSandboxOptions {
  /** The disposable clone; the only tree besides the output directory that commands may write. */
  readonly root: string;
  /** The per-run output directory (temp files, npm cache); it must sit outside every protected tree. */
  readonly outputDirectory: string;
  /** Trees commands may neither read nor write. Tirion's homes are always added. */
  readonly deniedPaths: readonly string[];
  readonly readOnlyPaths: readonly string[];
  readonly commandAllowlist: readonly string[];
  /** The fixed program search path; absolute, canonical, and outside the clone and output directory. */
  readonly pathDirectories: readonly string[];
  readonly timeoutMs?: number;
}

/**
 * Every IP connection in or out is denied, loopback included, so candidate code cannot reach the internet or any
 * host service. The one exception is Unix-domain sockets under the run's private 0700 output directory, where only
 * the sandboxed processes themselves can create listeners (test runners use them for IPC).
 */
export function validationNetworkRules(outputDirectory: string): string {
  const literal = `"${outputDirectory.replace(/\\/g, "\\\\").replace(/"/g, "\\\"")}"`;
  return [
    "(deny network-outbound)",
    "(deny network-inbound)",
    `(allow network-inbound (local unix-socket (subpath ${literal})))`,
    `(allow network-outbound (remote unix-socket (subpath ${literal})))`,
  ].join("\n");
}

/** The system directories plus the running Node's own directory, where npm lives beside node. */
export function defaultValidationPath(): string[] {
  return [...new Set([dirname(process.execPath), "/usr/bin", "/bin", "/usr/sbin", "/sbin"])];
}

/**
 * The sandbox for a candidate's validation commands: Seatbelt write confinement to the clone and one output
 * directory, kernel read-and-write denies for the source checkout, NightWatch data, and Tirion's homes, a pinned
 * PATH that never reaches into a checkout's node_modules, and the network off (loopback included). It refuses to
 * exist unless every one of those holds on this host.
 */
export async function createValidationSandbox(options: ValidationSandboxOptions): Promise<LocalSandbox> {
  if (process.platform !== "darwin") {
    throw new Error("Validation sandbox refused: macos-seatbelt is required on this worker, and this host is not macOS.");
  }
  if (!isAbsolute(options.root)) {
    throw new Error("Validation sandbox refused: an absolute clone root is required.");
  }
  const root = resolve(options.root);
  const outputDirectory = assertTirionOutputDirectory(options.outputDirectory, root);
  const deniedPaths = [...new Set([...options.deniedPaths, TIRION_HOME, TIRION_CONFIG_HOME].map((path) => resolve(path)))];
  const pathOptions = { root, outputDirectory, deniedPaths, readOnlyPaths: options.readOnlyPaths };
  assertCodingPaths(pathOptions);
  if (options.pathDirectories.length === 0) {
    throw new Error("Validation sandbox refused: a fixed PATH is required.");
  }
  for (const directory of options.pathDirectories) {
    if (!isAbsolute(directory) || resolve(directory) !== directory || pathsOverlap(directory, root) || pathsOverlap(directory, outputDirectory)
      || deniedPaths.some((denied) => pathsOverlap(directory, denied))) {
      throw new Error(`Validation sandbox refused: PATH directory ${directory} is not a fixed system location outside the clone.`);
    }
  }
  await ensureApprovalHome();
  const network = validationNetworkRules(outputDirectory);
  const policy: LocalSandboxPolicy = {
    mode: "local",
    root,
    // The kernel network block is this sandbox's own profile (validationNetworkRules), not omega's `none`, whose
    // trailing denies cannot carry the private Unix-socket exception that test runners' IPC needs.
    network: "full",
    inheritEnv: false,
    confineShell: "required",
    extraWritablePaths: [outputDirectory],
    commandAllowlist: [...options.commandAllowlist],
    timeoutMs: options.timeoutMs,
    env: { PATH: options.pathDirectories.join(":") },
    antiLeak: {
      forbiddenPaths: [APPROVAL_HOME, repoEnvPath(root), ...deniedPaths],
    },
  };
  const plans: SandboxShellConfinement[] = [];
  const base = tirionCodingSandboxClass(deniedPaths, [...options.readOnlyPaths]);
  const ValidationSandbox = class extends base {
    protected override planShellConfinement(input: SandboxShellConfinementInput): SandboxShellConfinement {
      const plan = super.planShellConfinement(input);
      const confined = plan.active && plan.profile !== undefined ? { ...plan, profile: `${plan.profile}\n${network}` } : plan;
      plans.push(confined);
      return confined;
    }
  };
  const sandbox = new ValidationSandbox(policy);
  if (plans.length === 0) {
    throw new Error("Validation sandbox refused: no Seatbelt plan was produced.");
  }
  for (const plan of plans) {
    assertTirionCodingPlan(plan, pathOptions);
    if (!plan.profile!.endsWith(network)) {
      throw new Error("Validation sandbox refused: the Seatbelt profile does not end with the network block.");
    }
  }
  assertTirionConfinement(sandbox);
  return sandbox;
}

export function missingSeatbeltPlan(root = resolve(".")): SandboxShellConfinement {
  return denyRepoEnvReads(
    resolveSandboxShellConfinement({
      ...confinementInput(tirionSandboxPolicy({ root })),
      platform: "darwin",
      hasExecutable: () => false,
    }),
    root,
  );
}

export { MACOS_SEATBELT_EXECUTABLE };
