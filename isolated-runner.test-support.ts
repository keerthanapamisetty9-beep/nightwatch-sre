import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { access, appendFile, mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { connect } from "node:net";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  RUNNER_CONTRACT,
  RUNNER_CONFIG_SCHEMA,
  RUNNER_EVIDENCE_SCHEMA,
  REQUIRED_RUNNER_CAPABILITIES,
  RunnerCrashedError,
  sealEvidence,
  workspaceDigest,
  type IsolatedRunnerDriver,
  type RunnerCapability,
  type RunnerIdentity,
  type RunnerPlatform,
  type RunnerSuiteEvidence,
  type RunnerValidationConfig,
  type TrustedRunnerConfig,
} from "./isolated-runner.js";
import { dependencyTreeDigest } from "./validation-dependencies.js";
import { shortTempRoot, suiteOutputSha256 } from "./validation-environment.js";

/**
 * TEST DOUBLE ONLY. A fake isolated runner that really receives the staged bundle (copying it into its own temp
 * directory and re-measuring it), but executes nothing: suite results are scripted. Its configuration is never
 * loaded from an operator file, so NightWatch never trusts it and validation through it is at most `simulated`.
 */

const execFileAsync = promisify(execFile);

export const FAKE_RUNNER_IDENTITY: RunnerIdentity = {
  id: "fake-test-runner",
  version: "0.0.0-test",
  kind: "simulated",
  imageDigest: `sha256:${"0".repeat(64)}`,
};

export const FAKE_PASSING_OUTPUT = "# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0\n";

export function fakeRunnerConfig(overrides: Partial<TrustedRunnerConfig> = {}): TrustedRunnerConfig {
  return {
    schema: RUNNER_CONFIG_SCHEMA,
    ...FAKE_RUNNER_IDENTITY,
    command: "/nonexistent/fake-test-runner",
    commandSha256: "0".repeat(64),
    hostWitnessAddress: "127.0.0.1",
    ...overrides,
  };
}

export interface FakeSuiteResult {
  readonly exitCode?: number | null;
  readonly timedOut?: boolean;
  readonly stdout?: string;
  readonly stderr?: string;
}

export interface FakeRunnerOptions {
  /** What the runner really is (used in probes and evidence). */
  readonly identity?: Partial<RunnerIdentity>;
  /** What `describe` claims, when it differs. */
  readonly declaredIdentity?: Partial<RunnerIdentity>;
  readonly platform?: Partial<RunnerPlatform>;
  readonly undeclare?: readonly RunnerCapability[];
  readonly unreachable?: boolean;
  readonly probes?: {
    readonly nestedSeatbelt?: boolean;
    /** Really connects to the host witness, as a runner sharing the host's loopback would. */
    readonly leakLoopback?: boolean;
    readonly approvalHomePresent?: boolean;
    readonly externalReached?: readonly string[];
    /** Really reads the host canary and reports host paths as visible, as a runner with host mounts would. */
    readonly exposeHostFiles?: boolean;
    readonly credentialFiles?: readonly string[];
    readonly extraEnvironment?: readonly string[];
    readonly staleNonce?: boolean;
    /** Leaks as above but reports full isolation, to prove the host's own witnesses catch it. */
    readonly conceal?: boolean;
  };
  readonly transfer?: { readonly tamper?: "workspace" | "dependencies" | "head" };
  readonly results?: Readonly<Record<string, FakeSuiteResult>>;
  readonly interruptAt?: string;
  readonly dropResultAt?: string;
  /** The driver crashes (rather than losing the VM) while running this suite. */
  readonly crashAt?: string;
  /** This suite's processes could not all be stopped. */
  readonly survivorsAt?: string;
  /** `destroy` fails: the VM or its workspace could not be removed. */
  readonly destroyFails?: boolean;
  readonly evidence?: {
    readonly omit?: string;
    readonly duplicate?: string;
    readonly incomplete?: boolean;
    readonly staleNonce?: boolean;
    /** Changed before sealing: the evidence is consistent but describes something else. */
    readonly reseal?: (evidence: Record<string, unknown>) => void;
    /** Changed after sealing: the hash no longer matches. */
    readonly tamper?: (evidence: Record<string, unknown>) => void;
  };
}

export interface FakeRunnerLog {
  readonly ops: string[];
  readonly ran: string[];
  received: {
    readonly entries: string[];
    readonly workspaceEntries: string[];
    readonly gitConfig: string;
    readonly commits: string[];
    readonly config: RunnerValidationConfig;
    readonly hasNodeModules: boolean;
  } | null;
  destroyed: boolean;
  /** Workspaces a simulated failed `destroy` left behind; the test removes them. */
  readonly leftovers: string[];
}

async function git(cwd: string, args: readonly string[]): Promise<string> {
  return (await execFileAsync("git", ["-C", cwd, ...args], { env: { PATH: "/usr/bin:/bin", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" } })).stdout.trim();
}

function exists(path: string): Promise<boolean> {
  return access(path).then(() => true, () => false);
}

export function fakeRunner(options: FakeRunnerOptions = {}): { driver: IsolatedRunnerDriver; config: TrustedRunnerConfig; log: FakeRunnerLog } {
  const identity: RunnerIdentity = { ...FAKE_RUNNER_IDENTITY, ...options.identity };
  const platform: RunnerPlatform = { os: "darwin", osVersion: "15.0", arch: process.arch, ...options.platform };
  const log: FakeRunnerLog = { ops: [], ran: [], received: null, destroyed: false, leftovers: [] };
  const probes = options.probes ?? {};

  const driver: IsolatedRunnerDriver = {
    describe: async () => {
      log.ops.push("describe");
      if (options.unreachable) throw new Error("connect ECONNREFUSED (fake runner offline)");
      return {
        contract: RUNNER_CONTRACT,
        identity: { ...identity, ...options.declaredIdentity },
        platform,
        capabilities: Object.fromEntries(REQUIRED_RUNNER_CAPABILITIES.map((capability) => [capability, !options.undeclare?.includes(capability)])),
      };
    },
    preflight: async (request) => {
      log.ops.push("preflight");
      let hostWitnessReached = false;
      if (probes.leakLoopback) {
        hostWitnessReached = await new Promise<boolean>((done) => {
          const socket = connect({ host: request.hostWitness.address, port: request.hostWitness.port });
          socket.on("connect", () => {
            socket.destroy();
            done(true);
          });
          socket.on("error", () => done(false));
        });
        await new Promise((done) => setTimeout(done, 50));
      }
      const canary = probes.exposeHostFiles ? await readFile(request.canaryPath, "utf8") : null;
      const conceal = probes.conceal === true;
      return {
        nonce: probes.staleNonce ? "0".repeat(32) : request.nonce,
        identity,
        platform,
        nestedSeatbelt: { ok: probes.nestedSeatbelt ?? true, detail: probes.nestedSeatbelt === false ? "sandbox_apply: Operation not permitted" : "sandbox-exec ran inside the runner." },
        privateLoopback: { ok: true, hostWitnessReached: conceal ? false : hostWitnessReached, detail: "Listened and connected on the runner's own 127.0.0.1." },
        disposableHome: { ok: true, approvalHomePresent: probes.approvalHomePresent ?? false, detail: "HOME is a fresh directory." },
        externalNetwork: {
          blocked: (probes.externalReached ?? []).length === 0,
          attempts: request.externalTargets.map((target) => ({ target, result: probes.externalReached?.includes(target) ? "connected" : "EHOSTUNREACH" })),
        },
        hostPaths: request.protectedPaths.map((path) => ({ path, accessible: probes.exposeHostFiles === true && !conceal })),
        canary: { accessible: canary !== null && !conceal, ...(canary !== null ? { sample: canary } : {}) },
        environmentVariables: ["PATH", "HOME", "TMPDIR", "CI", "LC_ALL", "TZ", "GEMINI_API_KEY", "SONAR_TOKEN", ...(probes.extraEnvironment ?? [])],
        credentialFiles: [...(probes.credentialFiles ?? [])],
      };
    },
    open: async (request) => {
      log.ops.push("open");
      const sessionId = `fake-${randomUUID()}`;
      const dir = await mkdtemp(join(await shortTempRoot(), "nwf-"));
      const openedAt = new Date().toISOString();
      const suites: RunnerSuiteEvidence[] = [];
      let config: RunnerValidationConfig | null = null;
      let workspaceSha256 = "";
      let dependencyTreeSha256: string | null = null;
      return {
        sessionId,
        receive: async (bundle) => {
          log.ops.push("receive");
          await execFileAsync("/bin/cp", ["-cR", join(bundle.directory, bundle.workspace), join(dir, "workspace")]);
          await execFileAsync("/bin/cp", [join(bundle.directory, bundle.configFile), join(dir, "validation.json")]);
          const workspace = join(dir, "workspace");
          const configBody = await readFile(join(dir, "validation.json"), "utf8");
          config = JSON.parse(configBody) as RunnerValidationConfig;
          if (options.transfer?.tamper === "workspace") await appendFile(join(workspace, "README.md"), "tampered in transit\n");
          if (options.transfer?.tamper === "dependencies") await appendFile(join(workspace, "node_modules", "left-pad", "index.js"), "// tampered\n");
          const hasNodeModules = await exists(join(workspace, "node_modules"));
          workspaceSha256 = (await workspaceDigest(workspace)).sha256;
          dependencyTreeSha256 = hasNodeModules ? (await dependencyTreeDigest(join(workspace, "node_modules"))).sha256 : null;
          log.received = {
            entries: (await readdir(dir)).sort(),
            workspaceEntries: (await readdir(workspace)).sort(),
            gitConfig: await readFile(join(workspace, ".git", "config"), "utf8"),
            commits: (await git(workspace, ["rev-list", "--all"])).split("\n").filter(Boolean),
            config,
            hasNodeModules,
          };
          return {
            nonce: request.nonce,
            sessionId,
            workspaceSha256,
            configSha256: createHash("sha256").update(configBody).digest("hex"),
            headRevision: options.transfer?.tamper === "head" ? "f".repeat(40) : await git(workspace, ["rev-parse", "HEAD"]),
            headTree: await git(workspace, ["rev-parse", "HEAD^{tree}"]),
            dependencyTreeSha256,
          };
        },
        runSuite: async (script) => {
          log.ops.push(`run ${script}`);
          if (!config?.suites.some((suite) => suite.script === script)) throw new Error(`${script} is not in validation.json`);
          log.ran.push(script);
          const startedAt = new Date().toISOString();
          if (options.interruptAt === script) return { script, exitCode: null, timedOut: false, interrupted: true, stdout: "", stderr: "", startedAt, completedAt: startedAt };
          if (options.dropResultAt === script) return {} as never;
          if (options.crashAt === script) throw new RunnerCrashedError(`The runner program crashed during run (exit 1): simulated crash in ${script}`);
          const scripted = options.results?.[script] ?? {};
          const result = {
            ...(options.survivorsAt === script ? { cleanup: "failed" as const } : {}),
            script,
            exitCode: scripted.exitCode === undefined ? 0 : scripted.exitCode,
            timedOut: scripted.timedOut ?? false,
            stdout: scripted.stdout ?? (script.startsWith("test:") ? FAKE_PASSING_OUTPUT : `${script} ok\n`),
            stderr: scripted.stderr ?? "",
            startedAt,
            completedAt: new Date().toISOString(),
          };
          suites.push({
            script,
            command: ["npm", "run", "--silent", script],
            exitCode: result.exitCode,
            timedOut: result.timedOut,
            durationMs: 1,
            outputSha256: suiteOutputSha256(result.stdout, result.stderr),
            startedAt: result.startedAt,
            completedAt: result.completedAt,
          });
          return result;
        },
        finish: async () => {
          log.ops.push("finish");
          const evidence: Record<string, unknown> = {
            schema: RUNNER_EVIDENCE_SCHEMA,
            nonce: options.evidence?.staleNonce ? "0".repeat(32) : request.nonce,
            sessionId,
            runner: identity,
            candidate: { revision: config?.candidate.revision, tree: config?.candidate.tree, patchSha256: config?.candidate.patchSha256 },
            workspaceSha256,
            dependencyTreeSha256,
            suites: [
              ...suites.filter((suite) => suite.script !== options.evidence?.omit),
              ...suites.filter((suite) => suite.script === options.evidence?.duplicate),
            ],
            startedAt: openedAt,
            completedAt: new Date().toISOString(),
            completed: !options.evidence?.incomplete,
          };
          options.evidence?.reseal?.(evidence);
          const sealed = sealEvidence(evidence) as Record<string, unknown>;
          options.evidence?.tamper?.(sealed);
          return sealed as never;
        },
        destroy: async () => {
          log.ops.push("destroy");
          if (options.destroyFails) log.leftovers.push(dir);
          if (options.destroyFails) throw new RunnerCrashedError("The runner program crashed during destroy (exit 1): simulated VM delete failure");
          await rm(dir, { recursive: true, force: true });
          log.destroyed = true;
        },
      };
    },
  };
  return { driver, config: fakeRunnerConfig(), log };
}
