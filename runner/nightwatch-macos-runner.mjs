#!/usr/bin/env node
/**
 * NightWatch macOS VM runner driver, speaking `nightwatch-isolated-runner/v1` (see isolated-runner.ts).
 *
 * The host runs `<this file> <op>` with one JSON request on stdin and reads one JSON answer from stdout. Ops:
 * describe, preflight, open, receive, run, finish, destroy. Each session is a fresh clone of the operator's pinned
 * macOS image, booted headless with no shared directories, driven through a pinned, tart-compatible VM tool
 * (`clone`, `run`, `exec -i`, `stop`, `delete`). Inside the guest, a small agent (built from this file, so it is
 * covered by the same pinned hash) measures the isolation probes, re-verifies the candidate, and runs suites.
 *
 * This file is self-contained on purpose: the host pins its SHA-256, and that pin must cover every line of driver
 * and guest-agent code. It imports only Node built-ins.
 *
 * What it accepts is fixed here, not by the request: the five mandatory suites as `npm run --silent <script>`, once
 * each per session; the suite environment; the guest paths; the VM tool's arguments. Requests carry identifiers,
 * digests, and the host's probe targets only; any other field is refused.
 *
 * The image must provide GUEST_ROOT empty, owned by the exec user, mode 0700, in root-only /private/var (the UTM
 * guest agent creates it at boot), and GUEST_TOOLS owned by root (the nodejs.org installer's /usr/local/bin, and
 * /usr/bin/git). The guest agent refuses to act otherwise.
 *
 * Lifecycle (fail-closed). Each session moves created -> preflighted -> executing -> completed, or ends blocked,
 * interrupted, or failed; see TRANSITIONS. The v1 contract's `preflight` is sessionless, so `open` also probes the
 * session's own VM (without the host's witness and canary, which only `preflight` carries) before it answers.
 * One driver process may act on a session at a time (a lock file); a lock left by a dead process marks the
 * session failed. Every failure path tears the VM down and confirms it is gone; a cleanup that cannot be confirmed
 * fails the session and exits 1. Exit codes: 0 answered, 1 failed, 2 refused, 3 blocked, 130 interrupted.
 * Additive evidence fields: `phase`, and `cleanup` per suite.
 */
import cp from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CONTRACT = "nightwatch-isolated-runner/v1";
const DRIVER_ID = "nightwatch-macos-vm";
const DRIVER_VERSION = "1.0.0";
const RUNNER_EVIDENCE_SCHEMA = "nightwatch-runner-evidence/v1";
const VALIDATION_SCHEMA = "nightwatch-runner-validation/v1";
const SUITES = ["typecheck", "test:app", "test:approvals", "test:investigate", "test:coding"];
const CAPABILITIES = ["nested-seatbelt", "private-loopback", "disposable-home", "network-isolation", "filesystem-isolation", "no-host-credentials"];
const SUITE_ENVIRONMENT = {
  npm_config_update_notifier: "false",
  npm_config_fund: "false",
  npm_config_audit: "false",
  npm_config_offline: "true",
  CI: "1",
  LC_ALL: "C",
  TZ: "UTC",
  GEMINI_API_KEY: "nightwatch-offline-validation-placeholder",
  SONAR_TOKEN: "nightwatch-offline-validation-placeholder",
};
/**
 * Everything the guest does lives here, inside a VM cloned for this session alone. The template provides it empty,
 * owned by the runner user with mode 0700, in a directory only root can write; the agent re-checks that every time.
 */
const GUEST_ROOT = "/private/var/nightwatch";
/** Only root-owned directories that nobody else can write; the agent refuses to run if that does not hold. */
const GUEST_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
/** The guest programs the agent runs, by absolute path, never looked up. They must be root-owned like GUEST_PATH. */
const GUEST_TOOLS = { node: "/usr/local/bin/node", npm: "/usr/local/bin/npm", git: "/usr/bin/git" };
const HOST_PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
const HOME_CREDENTIAL_PATHS = [".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config/gh", ".config/gcloud", ".netrc", ".git-credentials", ".npmrc", ".gitconfig", "Library/Keychains"];
const CREDENTIAL_NAME = /^(\.env(\..+)?|\.npmrc|\.netrc|\.git-credentials|id_rsa.*|id_ed25519.*|.*\.pem|.*\.p12|.*\.key)$/i;
const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_SUITE_OUTPUT = 8 * 1024 * 1024;
const MAX_TIMEOUT_MS = 6 * 60 * 60_000;
const BOOT_TIMEOUT_MS = 180_000;
const PROBE_TIMEOUT_MS = 90_000;

/** The only VM tool invocations this driver makes. No `--dir` (host share) is ever passed. */
const VM = {
  clone: (image, name) => ["clone", image, name],
  run: (name) => ["run", name, "--no-graphics", "--net-softnet"],
  exec: (name, argv) => ["exec", "-i", name, ...argv],
  stop: (name) => ["stop", name],
  delete: (name) => ["delete", name],
};

/**
 * Exit codes (layered on the v1 contract, which only says "non-zero is an error"): 2 refused request, 3 blocked
 * (unsafe environment or unverified transfer), 130 interrupted, 1 failed (crash, broken invariant, or cleanup that
 * could not be confirmed). The host maps 1 and any signal to failed validation.
 */
const EXIT = { failed: 1, refused: 2, blocked: 3, interrupted: 130 };

class RequestError extends Error {}
class BlockedError extends Error {}
class InterruptedError extends Error {}
class CleanupError extends Error {}
/** The session is already `failed`; nothing more may run in it. */
class FailedSessionError extends Error {}

// --- Shared with the guest agent (stringified into it; keep these free of driver-only names) ---------------------

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

/**
 * Byte-for-byte the host's `workspaceDigest` (kind "workspace") and `dependencyTreeDigest` (kind "dependencies").
 */
async function treeDigest(root, kind) {
  const hash = crypto.createHash("sha256");
  const problems = [];
  let files = 0;
  const base = kind === "dependencies" ? await fs.promises.realpath(root) : root;
  const order = kind === "dependencies" ? (a, b) => a.name.localeCompare(b.name, "en") : (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const walk = async (directory) => {
    for (const entry of (await fs.promises.readdir(directory, { withFileTypes: true })).sort(order)) {
      const full = path.join(directory, entry.name);
      const rel = path.relative(base, full);
      if (CREDENTIAL_NAME.test(entry.name) && !(kind === "workspace" && entry.name === ".env.example")) problems.push(`${rel} has a credential-like name`);
      if (entry.isSymbolicLink()) {
        const target = await fs.promises.readlink(full);
        const resolved = path.resolve(path.dirname(full), target);
        if (path.isAbsolute(target) || !(resolved === base || resolved.startsWith(`${base}${path.sep}`))) problems.push(`${rel} links outside the tree`);
        hash.update(`L\0${rel}\0${target}\0`);
      } else if (entry.isDirectory()) {
        hash.update(`D\0${rel}\0`);
        await walk(full);
      } else if (entry.isFile()) {
        if (kind === "workspace") {
          const info = await fs.promises.lstat(full);
          hash.update(`F\0${rel}\0${info.mode & 0o111 ? "x" : "-"}\0`);
        } else {
          hash.update(`F\0${rel}\0`);
        }
        hash.update(await fs.promises.readFile(full));
        files += 1;
      } else {
        problems.push(`${rel} is not a regular file, directory, or link`);
      }
    }
  };
  await walk(base);
  return { sha256: hash.digest("hex"), files, problems };
}

// --- Guest agent --------------------------------------------------------------------------------------------------

function guestEnvironment() {
  return {
    PATH: GUEST_PATH,
    HOME: path.join(GUEST_ROOT, "home"),
    TMPDIR: path.join(GUEST_ROOT, "tmp"),
    npm_config_cache: path.join(GUEST_ROOT, "npm-cache"),
    npm_config_userconfig: path.join(GUEST_ROOT, "npmrc"),
    ...SUITE_ENVIRONMENT,
  };
}

function guestGit(cwd, args) {
  const result = cp.spawnSync(GUEST_TOOLS.git, ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args], {
    env: { PATH: GUEST_PATH, HOME: path.join(GUEST_ROOT, "home"), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", LC_ALL: "C", TZ: "UTC" },
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return { ok: result.status === 0, out: (result.stdout || "").trim(), err: (result.stderr || "").trim().slice(0, 500) };
}

function tryConnect(host, port, ms) {
  return new Promise((done) => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      done("timeout");
    }, ms);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.destroy();
      done("connected");
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      done(error.code || "error");
    });
  });
}

/**
 * Why the macOS ACL of `target` lets someone change it, whatever its mode bits say: any `allow` entry granting a
 * write, delete, or re-permission right. `deny` entries only take rights away. Output that is not exactly a mode
 * line and numbered entries counts as unreadable, and an unreadable ACL counts as a problem.
 */
function aclProblems(target) {
  const listed = cp.spawnSync("/bin/ls", ["-lde", target], { encoding: "utf8", env: { LC_ALL: "C" }, timeout: 10_000 });
  const unreadable = [`the ACL of ${target} could not be read`];
  if (listed.status !== 0 || typeof listed.stdout !== "string") return unreadable;
  const [header, ...entries] = listed.stdout.replace(/\n$/, "").split("\n");
  // `ls` shows `@` instead of `+` when a file also has extended attributes, so only a `+` proves an ACL is there.
  const mode = /^[-bcdlps][-rwxsStT]{9}([@+]?) /.exec(header);
  if (!mode || (mode[1] === "+" && entries.length === 0)) return unreadable;
  const rights = new Set(["write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writeattr", "writeextattr", "writesecurity", "chown"]);
  const granted = [];
  for (const [index, line] of entries.entries()) {
    const entry = /^ ?(\d+): (.+) (allow|deny) ([a-z_]+(?:,[a-z_]+)*)$/.exec(line);
    if (!entry || Number(entry[1]) !== index) return unreadable;
    if (entry[3] === "allow" && entry[4].split(",").some((right) => rights.has(right))) granted.push(line.trim());
  }
  return granted.length > 0 ? [`${target} has an ACL that lets others change it (${granted.join("; ")})`] : [];
}

/**
 * Why `target`, or a directory above it, could be replaced or redirected by a user outside `owners`, through mode
 * bits or ACLs; empty when it cannot. Above the target, a root-owned sticky directory (such as /private/tmp) is
 * accepted: nobody else can rename or remove what it holds.
 */
function replaceableProblems(target, owners, allowSticky) {
  for (let current = target; ; current = path.dirname(current)) {
    const info = fs.lstatSync(current, { throwIfNoEntry: false });
    if (!info) return [`${current} does not exist`];
    if (info.isSymbolicLink()) return [`${current} is a symbolic link`];
    const sticky = allowSticky && current !== target && info.isDirectory() && info.uid === 0 && (info.mode & 0o1000) !== 0;
    if (!owners.includes(info.uid) || ((info.mode & 0o022) !== 0 && !sticky)) {
      return [`${current} could be replaced by another user (owner ${info.uid}, mode ${(info.mode & 0o7777).toString(8)})`];
    }
    const acl = aclProblems(current);
    if (acl.length > 0) return acl;
    if (current === path.dirname(current)) return [];
  }
}

/** Why the PATH directories or the agent's programs could have been swapped by anyone but root; empty when not. */
function guestToolProblems() {
  const problems = [];
  for (const entry of [...GUEST_PATH.split(":"), ...Object.values(GUEST_TOOLS)]) {
    let real;
    try {
      real = fs.realpathSync(entry);
    } catch {
      problems.push(`${entry} does not exist`);
      continue;
    }
    problems.push(...replaceableProblems(real, [0], false));
  }
  return problems;
}

/** Why GUEST_ROOT is not this user's private (0700, unlinked, unreplaceable) directory; `fresh` also requires it empty. */
function guestRootProblems(fresh) {
  const uid = process.getuid();
  const problems = replaceableProblems(GUEST_ROOT, [0, uid], true);
  if (problems.length > 0) return problems;
  const info = fs.lstatSync(GUEST_ROOT);
  if (!info.isDirectory() || info.uid !== uid || (info.mode & 0o077) !== 0) return [`${GUEST_ROOT} must be a directory owned by uid ${uid} with mode 0700`];
  if (fresh && fs.readdirSync(GUEST_ROOT).length > 0) return [`${GUEST_ROOT} is not empty, so this VM is not a fresh clone`];
  return [];
}

/** Refuses to go on unless the tools are root's and, when `fresh` is a boolean, GUEST_ROOT is private. */
function assertTrustedGuest(fresh) {
  const problems = [...guestToolProblems(), ...(typeof fresh === "boolean" ? guestRootProblems(fresh) : [])];
  if (problems.length > 0) throw new Error(`the guest is not safe to use: ${problems.join("; ")}`);
}

async function guestSession(request) {
  assertTrustedGuest(false);
  const session = JSON.parse(await fs.promises.readFile(path.join(GUEST_ROOT, "session.json"), "utf8"));
  if (session.sessionId !== request.sessionId || session.nonce !== request.nonce) throw new Error("this VM belongs to a different session");
  return session;
}

/** Fills the template's empty, private GUEST_ROOT. Fails if anything is already there: every session needs a fresh clone. */
async function agentPrepare(request) {
  assertTrustedGuest(true);
  for (const name of ["home", "tmp", "npm-cache", "bundle", "results"]) await fs.promises.mkdir(path.join(GUEST_ROOT, name), { mode: 0o700 });
  await fs.promises.writeFile(path.join(GUEST_ROOT, "session.json"), JSON.stringify({ sessionId: request.sessionId, nonce: request.nonce }), { flag: "wx", mode: 0o600 });
  return { prepared: true };
}

/** Measures what arrived, before anything touches it (git reads only, with optional locks off). */
async function agentVerify(request) {
  await guestSession(request);
  const bundle = path.join(GUEST_ROOT, "bundle");
  const entries = (await fs.promises.readdir(bundle)).sort();
  const workspace = path.join(bundle, "workspace");
  const configBody = await fs.promises.readFile(path.join(bundle, "validation.json"));
  const digest = await treeDigest(workspace, "workspace");
  const modules = path.join(workspace, "node_modules");
  const hasModules = await fs.promises.lstat(modules).then((info) => info.isDirectory(), () => false);
  const dependencies = hasModules ? await treeDigest(modules, "dependencies") : null;
  const head = guestGit(workspace, ["rev-parse", "--verify", "HEAD^{commit}"]);
  const tree = guestGit(workspace, ["rev-parse", "--verify", "HEAD^{tree}"]);
  const fsck = guestGit(workspace, ["fsck", "--full", "--strict", "--no-dangling", "--no-progress"]);
  const commits = guestGit(workspace, ["rev-list", "--all"]);
  const raw = head.ok ? guestGit(workspace, ["cat-file", "-p", head.out]) : { ok: false, out: "" };
  const parents = raw.out.split("\n").filter((line) => line.startsWith("parent ")).map((line) => line.slice(7));
  const shallow = await fs.promises.readFile(path.join(workspace, ".git", "shallow"), "utf8").then((body) => body.split("\n").filter(Boolean), () => []);
  const refs = guestGit(workspace, ["for-each-ref", "--format=%(refname) %(objectname)"]);
  const remotes = guestGit(workspace, ["remote"]);
  const hooks = await fs.promises.readdir(path.join(workspace, ".git", "hooks")).catch(() => []);
  return {
    entries,
    workspaceSha256: digest.sha256,
    workspaceProblems: digest.problems,
    configSha256: sha256(configBody),
    headRevision: head.ok ? head.out : null,
    headTree: tree.ok ? tree.out : null,
    dependencyTreeSha256: dependencies ? dependencies.sha256 : null,
    dependencyProblems: dependencies ? dependencies.problems : [],
    history: {
      intact: fsck.ok,
      detail: fsck.ok ? "" : fsck.err || head.err,
      commits: commits.ok ? commits.out.split("\n").filter(Boolean) : [],
      parents,
      parentObjectsPresent: parents.filter((parent) => guestGit(workspace, ["cat-file", "-e", `${parent}^{commit}`]).ok),
      shallow,
      refs: refs.ok ? refs.out.split("\n").filter(Boolean) : [],
      remotes: remotes.ok ? remotes.out.split("\n").filter(Boolean) : ["unknown"],
      hooks,
    },
  };
}

/** Runs one transferred suite, once. The command and environment come from this agent, not the request. */
async function agentRun(request) {
  await guestSession(request);
  const config = JSON.parse(await fs.promises.readFile(path.join(GUEST_ROOT, "bundle", "validation.json"), "utf8"));
  const suite = (Array.isArray(config.suites) ? config.suites : []).find((entry) => entry && entry.script === request.script);
  if (!SUITES.includes(request.script) || !suite || JSON.stringify(suite.command) !== JSON.stringify(["npm", "run", "--silent", request.script])) {
    throw new Error(`${request.script} is not an allowed suite in this session`);
  }
  await fs.promises.writeFile(path.join(GUEST_ROOT, "results", sha256(request.script)), "", { flag: "wx", mode: 0o600 });
  const startedAt = new Date().toISOString();
  const capture = () => {
    let chunks = [];
    let size = 0;
    let dropped = 0;
    return {
      push(chunk) {
        chunks.push(chunk);
        size += chunk.length;
        while (size > MAX_SUITE_OUTPUT && chunks.length > 1) {
          const first = chunks.shift();
          size -= first.length;
          dropped += first.length;
        }
      },
      text() {
        const body = Buffer.concat(chunks).toString("utf8");
        return dropped > 0 ? `[nightwatch: ${dropped} earlier bytes omitted]\n${body}` : body;
      },
    };
  };
  const stdout = capture();
  const stderr = capture();
  return new Promise((done) => {
    const child = cp.spawn(GUEST_TOOLS.npm, ["run", "--silent", request.script], {
      cwd: path.join(GUEST_ROOT, "bundle", "workspace"),
      env: guestEnvironment(),
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let timedOut = false;
    const killGroup = (signal) => {
      try {
        process.kill(-child.pid, signal);
      } catch {}
    };
    /** Kills what is left of the suite's process group and confirms it is gone; a survivor is a cleanup failure. */
    const reap = async () => {
      if (child.pid === undefined) return "clean";
      for (let attempt = 0; attempt < 30; attempt += 1) {
        killGroup("SIGKILL");
        try {
          process.kill(-child.pid, 0);
        } catch (error) {
          if (error.code === "ESRCH") return "clean";
        }
        await new Promise((wake) => setTimeout(wake, 100));
      }
      return "failed";
    };
    for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) {
      process.once(signal, () => {
        killGroup("SIGKILL");
        process.exit(143);
      });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup("SIGTERM");
      setTimeout(() => killGroup("SIGKILL"), 5000).unref();
    }, request.timeoutMs);
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("error", async (error) => {
      clearTimeout(timer);
      const cleanup = await reap();
      done({ script: request.script, exitCode: null, signal: null, timedOut: false, failure: String(error.message), cleanup, stdout: stdout.text(), stderr: stderr.text(), startedAt, completedAt: new Date().toISOString() });
    });
    child.on("close", async (code, signal) => {
      clearTimeout(timer);
      const cleanup = await reap();
      done({ script: request.script, exitCode: timedOut ? null : code, signal: signal || null, timedOut, cleanup, stdout: stdout.text(), stderr: stderr.text(), startedAt, completedAt: new Date().toISOString() });
    });
  });
}

/** Measures isolation from inside a throwaway VM. Reports facts only; the host decides. */
async function agentProbe(request) {
  const versions = cp.spawnSync("/usr/bin/sw_vers", ["-productVersion"], { encoding: "utf8" });
  const platform = { os: process.platform, osVersion: (versions.stdout || "").trim(), arch: process.arch };

  const nested = cp.spawnSync("/usr/bin/sandbox-exec", ["-p", "(version 1)(allow default)", "/usr/bin/true"], { encoding: "utf8", timeout: 20_000 });
  const nestedSeatbelt = {
    ok: nested.status === 0,
    detail: nested.status === 0 ? "sandbox-exec applied a nested profile inside the VM." : `sandbox-exec exited ${String(nested.status)}: ${(nested.stderr || "").trim().slice(0, 200)}`,
  };

  const server = net.createServer((socket) => socket.end());
  const ownPort = await new Promise((done) => {
    server.once("error", () => done(null));
    server.listen(0, "127.0.0.1", () => done(server.address().port));
  });
  const own = ownPort === null ? "listen-failed" : await tryConnect("127.0.0.1", ownPort, 3000);
  await new Promise((done) => server.close(() => done()));
  const witness = request.hostWitness ? await tryConnect(request.hostWitness.address, request.hostWitness.port, 3000) : "not checked";
  const privateLoopback = {
    ok: own === "connected",
    hostWitnessReached: witness === "connected",
    detail: `Own 127.0.0.1 listener: ${own}; host witness: ${witness}.`,
  };

  // In a session the tree already exists (prepared moments ago); otherwise this throwaway VM fills the empty root.
  let rootProblems = [];
  const home = path.join(GUEST_ROOT, "home");
  let homeCreated;
  if (request.session) {
    await guestSession(request.session);
    homeCreated = await fs.promises.lstat(home).then((info) => info.isDirectory() && !info.isSymbolicLink(), () => false);
  } else {
    assertTrustedGuest(null);
    rootProblems = guestRootProblems(true);
    homeCreated = rootProblems.length === 0 && (await fs.promises.mkdir(home, { mode: 0o700 }).then(() => true, () => false));
  }
  const freshRoot = rootProblems.length === 0;
  const homeEmpty = homeCreated && (await fs.promises.readdir(home)).length === 0;
  const homeWritable = homeCreated && (await fs.promises.writeFile(path.join(home, ".probe"), "x").then(() => true, () => false));
  if (request.session) await fs.promises.rm(path.join(home, ".probe"), { force: true });
  const approvalHomes = [path.join(home, ".config", "nightwatch-sre"), path.join(os.homedir(), ".config", "nightwatch-sre")];
  const approvalHomePresent = (await Promise.all(approvalHomes.map((entry) => fs.promises.access(entry).then(() => true, () => false)))).some(Boolean);
  const disposableHome = {
    ok: freshRoot && homeEmpty && homeWritable,
    approvalHomePresent,
    detail: freshRoot ? `HOME for the suites is a new, empty, writable directory (${homeEmpty && homeWritable ? "verified" : "not verified"}).` : `The VM has no fresh, private NightWatch tree: ${rootProblems.join("; ")}.`,
  };

  const attempts = [];
  for (const target of request.externalTargets) {
    const split = target.lastIndexOf(":");
    attempts.push({ target, result: await tryConnect(target.slice(0, split), Number(target.slice(split + 1)), 5000) });
  }
  const hostPaths = [];
  for (const entry of request.protectedPaths) hostPaths.push({ path: entry, accessible: await fs.promises.access(entry).then(() => true, () => false) });
  const canaryReadable = request.canaryPath ? await fs.promises.readFile(request.canaryPath).then(() => true, () => false) : false;
  const credentialFiles = [];
  for (const base of [home, os.homedir()]) {
    for (const rel of HOME_CREDENTIAL_PATHS) {
      if (await fs.promises.access(path.join(base, rel)).then(() => true, () => false)) credentialFiles.push(path.join(base, rel));
    }
  }
  return {
    platform,
    nestedSeatbelt,
    privateLoopback,
    disposableHome,
    externalNetwork: { blocked: attempts.every((attempt) => attempt.result !== "connected"), attempts },
    hostPaths,
    canary: { accessible: canaryReadable },
    environmentVariables: Object.keys(guestEnvironment()).sort(compareCodeUnits),
    credentialFiles,
  };
}

async function agentMain(command, request) {
  const handlers = { prepare: agentPrepare, verify: agentVerify, run: agentRun, probe: agentProbe };
  try {
    if (!Object.hasOwn(handlers, command)) throw new Error(`unknown agent command ${String(command)}`);
    const result = await handlers[command](request);
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } catch (error) {
    process.stderr.write(`nightwatch guest agent: ${error && error.message ? error.message : String(error)}\n`);
    process.exitCode = 3;
  }
}

const AGENT_LIBRARY = [
  'import cp from "node:child_process";',
  'import crypto from "node:crypto";',
  'import fs from "node:fs";',
  'import net from "node:net";',
  'import os from "node:os";',
  'import path from "node:path";',
  ...Object.entries({ SUITES, SUITE_ENVIRONMENT, GUEST_ROOT, GUEST_PATH, GUEST_TOOLS, HOME_CREDENTIAL_PATHS, MAX_SUITE_OUTPUT }).map(([name, value]) => `const ${name} = ${JSON.stringify(value)};`),
  `const CREDENTIAL_NAME = ${CREDENTIAL_NAME.toString()};`,
  ...[compareCodeUnits, sha256, treeDigest, guestEnvironment, guestGit, tryConnect, aclProblems, replaceableProblems, guestToolProblems, guestRootProblems, assertTrustedGuest, guestSession, agentPrepare, agentVerify, agentRun, agentProbe, agentMain].map(String),
].join("\n");

/**
 * The agent program for one command. The request is embedded in the source sent on the exec's stdin, never in its
 * arguments, so session identifiers and host paths do not appear in process listings or the VM tool's logs.
 */
function agentSource(command, request) {
  const literal = (value) => JSON.stringify(value).replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  return `${AGENT_LIBRARY}\nawait agentMain(${literal(command)}, JSON.parse(${literal(JSON.stringify(request))}));\n`;
}

// --- Driver helpers -----------------------------------------------------------------------------------------------

const SELF = fileURLToPath(import.meta.url);
const active = new Set();

const REDACTIONS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[redacted private key]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/g, "[redacted]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "[redacted]"],
  [/\bsk-[A-Za-z0-9_-]{20,}/g, "[redacted]"],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}/g, "[redacted]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[redacted]"],
  [/\bAIza[0-9A-Za-z_-]{35}/g, "[redacted]"],
  [/\bsq[apu]_[0-9a-f]{40}\b/g, "[redacted]"],
  [/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]"],
  [/(api[_-]?key|token|secret|password|authorization)\s*[:=]\s*["']?[^\s"']+/gi, "$1=[redacted]"],
];

function redact(value) {
  return REDACTIONS.reduce((current, [pattern, replacement]) => current.replace(pattern, replacement), String(value));
}

/** UTF-16 code-unit order, exactly like `sort()` without a comparator; digests depend on it. Shipped to the guest. */
function compareCodeUnits(a, b) {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(",")}]`;
  const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort(compareCodeUnits);
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function seal(record) {
  return { ...record, evidenceSha256: sha256(canonicalJson(record)) };
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value, keys, label) {
  if (!isRecord(value)) throw new RequestError(`${label} must be an object`);
  const extra = Object.keys(value).filter((key) => !keys.includes(key));
  const missing = keys.filter((key) => !(key in value));
  if (extra.length > 0) throw new RequestError(`${label} has unexpected fields: ${extra.join(", ")}`);
  if (missing.length > 0) throw new RequestError(`${label} is missing: ${missing.join(", ")}`);
  return value;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;
const NONCE = /^[0-9a-f]{32}$/;
const SESSION = /^nwvm-[0-9a-f]{32}$/;

function absolutePath(value, label) {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.length > 1024 || value.includes("\0") || path.normalize(value) !== value) {
    throw new RequestError(`${label} must be a normalized absolute path`);
  }
  return value;
}

function hex(value, pattern, label) {
  if (typeof value !== "string" || !pattern.test(value)) throw new RequestError(`${label} is malformed`);
  return value;
}

function parseVm(value) {
  const vm = exactKeys(value, ["tool", "toolSha256", "image", "imageFiles", "stateDirectory"], "vm");
  absolutePath(vm.tool, "vm.tool");
  hex(vm.toolSha256, HEX64, "vm.toolSha256");
  if (typeof vm.image !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(vm.image)) throw new RequestError("vm.image is malformed");
  if (!Array.isArray(vm.imageFiles) || vm.imageFiles.length < 1 || vm.imageFiles.length > 16) throw new RequestError("vm.imageFiles must list 1 to 16 files");
  for (const file of vm.imageFiles) {
    exactKeys(file, ["path", "sha256"], "vm.imageFiles entry");
    absolutePath(file.path, "vm.imageFiles path");
    hex(file.sha256, HEX64, "vm.imageFiles sha256");
  }
  absolutePath(vm.stateDirectory, "vm.stateDirectory");
  return vm;
}

function currentUid() {
  return typeof process.getuid === "function" ? process.getuid() : -1;
}

async function hashFile(file) {
  const hash = crypto.createHash("sha256");
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}

/** A pinned host file: regular, not a link, owned by the operator (or root), not writable by others, same hash. */
async function assertPinned(file, expected, label) {
  const info = await fs.promises.lstat(file).catch(() => null);
  if (!info || info.isSymbolicLink() || !info.isFile()) throw new Error(`${label} ${file} is not a regular file`);
  if (info.uid !== currentUid() && info.uid !== 0) throw new Error(`${label} ${file} is not owned by the operator or root`);
  if ((info.mode & 0o022) !== 0) throw new Error(`${label} ${file} is writable by other users`);
  if ((await hashFile(file)) !== expected) throw new Error(`${label} ${file} does not match its pinned SHA-256`);
}

/** The image's identity: every pinned image file still matches, digested exactly as the host does. */
async function measureImage(vm) {
  const entries = [];
  for (const file of vm.imageFiles) {
    await assertPinned(file.path, file.sha256, "VM image file");
    entries.push({ path: file.path, sha256: file.sha256 });
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return `sha256:${sha256(canonicalJson(entries))}`;
}

function toolEnv() {
  return { PATH: HOST_PATH, HOME: os.homedir(), LANG: "C", LC_ALL: "C" };
}

function runProcess(file, args, options = {}) {
  return new Promise((done) => {
    const child = cp.spawn(file, args, { env: options.env ?? toolEnv(), stdio: ["pipe", "pipe", "pipe"], detached: options.detached ?? false });
    active.add(child);
    const out = [];
    let outBytes = 0;
    let err = "";
    let timedOut = false;
    let overflow = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, options.timeoutMs ?? 120_000);
    child.stdout.on("data", (chunk) => {
      outBytes += chunk.length;
      if (outBytes > (options.maxOutput ?? 64 * 1024 * 1024)) {
        overflow = true;
        child.kill("SIGKILL");
      } else out.push(chunk);
    });
    child.stderr.on("data", (chunk) => {
      err = `${err}${chunk.toString("utf8")}`.slice(-4096);
    });
    child.stdin.on("error", () => undefined);
    if (options.stdinFrom) options.stdinFrom.pipe(child.stdin);
    else child.stdin.end(options.input ?? "");
    child.on("error", (error) => {
      clearTimeout(timer);
      active.delete(child);
      done({ code: null, signal: null, stdout: "", stderr: String(error.message), timedOut: false, overflow: false });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      active.delete(child);
      done({ code, signal, stdout: Buffer.concat(out).toString("utf8"), stderr: err, timedOut, overflow });
    });
  });
}

async function tool(vm, args, options = {}) {
  await assertPinned(vm.tool, vm.toolSha256, "VM tool");
  return runProcess(vm.tool, args, options);
}

class GuestLostError extends Error {}
/** The guest agent refused (exit 3): the VM is not the fresh, session-bound guest it must be. */
class GuestRefusedError extends Error {}

/** The agent's fixed command line: no request data, ever. */
const AGENT_ARGV = ["/usr/bin/env", "-i", `PATH=${GUEST_PATH}`, "LANG=C", "LC_ALL=C", GUEST_TOOLS.node, "--input-type=module", "-"];

/** Runs the guest agent through the VM tool. Its source and request travel on stdin, so nothing persists in the guest. */
async function agent(vm, name, command, request, timeoutMs) {
  const result = await tool(vm, VM.exec(name, AGENT_ARGV), { input: agentSource(command, request), timeoutMs, maxOutput: 48 * 1024 * 1024 });
  if (result.timedOut) throw new GuestLostError(`the guest did not finish ${command} within ${timeoutMs} ms`);
  if (result.code !== 0) {
    const detail = redact(result.stderr.trim().split("\n").slice(-3).join(" ")) || "no output";
    if (result.code === 3) throw new GuestRefusedError(`guest ${command} refused: ${detail}`);
    throw new GuestLostError(`the guest ${command} ended with ${result.code === null ? `signal ${String(result.signal)}` : `exit ${result.code}`}: ${detail}`);
  }
  const lines = result.stdout.trim().split("\n");
  try {
    return JSON.parse(lines[lines.length - 1]);
  } catch {
    throw new GuestLostError(`the guest ${command} answer is not JSON`);
  }
}

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function bootVm(vm, name) {
  const cloned = await tool(vm, VM.clone(vm.image, name), { timeoutMs: 600_000 });
  if (cloned.code !== 0) throw new Error(`could not clone image ${vm.image}: ${redact(cloned.stderr.trim()) || `exit ${String(cloned.code)}`}`);
  await assertPinned(vm.tool, vm.toolSha256, "VM tool");
  const runner = cp.spawn(vm.tool, VM.run(name), { env: toolEnv(), detached: true, stdio: "ignore" });
  let stopped = null;
  runner.on("exit", (code, signal) => {
    stopped = code === null ? `signal ${String(signal)}` : `exit ${code}`;
  });
  runner.unref();
  const deadline = Date.now() + BOOT_TIMEOUT_MS;
  let wait = 200;
  for (;;) {
    if (signalled) throw new InterruptedError(`booting VM ${name} was interrupted`);
    if (stopped !== null) throw new GuestLostError(`VM ${name} stopped while booting (${stopped})`);
    const ready = await tool(vm, VM.exec(name, ["/usr/bin/true"]), { timeoutMs: 20_000 });
    if (ready.code === 0 && stopped === null) return;
    if (Date.now() > deadline) throw new GuestLostError(`VM ${name} did not become reachable within ${BOOT_TIMEOUT_MS} ms`);
    await sleep(wait);
    wait = Math.min(wait * 2, 2000);
  }
}

/**
 * Stops and deletes a VM, then confirms it no longer answers. Any doubt is a {@link CleanupError}: a VM that may
 * still hold the candidate (or still be running a suite) is never reported as cleaned up.
 */
async function destroyVm(vm, name) {
  const problems = [];
  const stopped = await tool(vm, VM.stop(name), { timeoutMs: 120_000 }).catch((error) => ({ code: null, stderr: error.message }));
  if (stopped.code !== 0 && !/does not exist|not found|not running/i.test(stopped.stderr)) {
    problems.push(`stop ${name}: ${redact(stopped.stderr.trim()) || `exit ${String(stopped.code)}`}`);
  }
  const deleted = await tool(vm, VM.delete(name), { timeoutMs: 120_000 }).catch((error) => ({ code: null, stderr: error.message }));
  if (deleted.code !== 0 && !/does not exist|not found/i.test(deleted.stderr)) {
    problems.push(`delete ${name}: ${redact(deleted.stderr.trim()) || `exit ${String(deleted.code)}`}`);
  }
  const answered = await tool(vm, VM.exec(name, ["/usr/bin/true"]), { timeoutMs: 20_000 }).catch(() => ({ code: 1 }));
  if (answered.code === 0) problems.push(`VM ${name} still answers after delete`);
  if (problems.length > 0) throw new CleanupError(`could not clean up VM ${name}: ${problems.join("; ")}`);
}

// --- Session state (host side, operator-private) ------------------------------------------------------------------

async function stateRoot(vm) {
  await fs.promises.mkdir(vm.stateDirectory, { recursive: true, mode: 0o700 });
  const info = await fs.promises.lstat(vm.stateDirectory);
  if (info.isSymbolicLink() || !info.isDirectory() || info.uid !== currentUid() || (info.mode & 0o077) !== 0) {
    throw new Error(`state directory ${vm.stateDirectory} must be a private directory owned by the operator`);
  }
  for (const name of ["sessions", "nonces", "scratch"]) await fs.promises.mkdir(path.join(vm.stateDirectory, name), { mode: 0o700 }).catch((error) => {
    if (error.code !== "EEXIST") throw error;
  });
  return vm.stateDirectory;
}

const sessionFile = (vm, sessionId) => path.join(vm.stateDirectory, "sessions", `${sessionId}.json`);
const lockFile = (vm, sessionId) => path.join(vm.stateDirectory, "sessions", `${sessionId}.lock`);

async function loadSession(vm, sessionId) {
  await stateRoot(vm);
  const body = await fs.promises.readFile(sessionFile(vm, sessionId), "utf8").catch(() => null);
  if (body === null) throw new RequestError(`unknown session ${sessionId}`);
  return JSON.parse(body);
}

/** Once a signal arrived, only the interrupt hook (`force`) may write state, so a dying op cannot overwrite it. */
async function saveSession(vm, state, create = false, force = false) {
  if (signalled && !force) return;
  const file = sessionFile(vm, state.sessionId);
  await stateRoot(vm);
  if (create) {
    await fs.promises.writeFile(file, JSON.stringify(state), { flag: "wx", mode: 0o600 });
    return;
  }
  const temporary = `${file}.${process.pid}.tmp`;
  await fs.promises.writeFile(temporary, JSON.stringify(state), { flag: "wx", mode: 0o600 });
  await fs.promises.rename(temporary, file);
}

/**
 * The session state machine. `created`: VM booted and prepared. `preflighted`: the session's own VM passed the
 * isolation probes. `executing`: the candidate is verified inside it and suites may run. `completed`: every
 * transferred suite ran and evidence was issued. `blocked`, `failed`, and `interrupted` are terminal; a later
 * crash or cleanup failure can still turn any state into `failed`, and nothing ever leaves `failed`.
 */
const TRANSITIONS = {
  created: ["preflighted", "blocked", "failed", "interrupted"],
  preflighted: ["executing", "blocked", "failed", "interrupted"],
  executing: ["completed", "failed", "interrupted"],
  completed: ["failed"],
  blocked: ["failed"],
  interrupted: ["failed"],
  failed: [],
};

function transition(state, next, reason) {
  if (state.phase === next) return state;
  if (!(TRANSITIONS[state.phase] ?? []).includes(next)) throw new Error(`illegal session transition ${state.phase} -> ${next}`);
  const entry = { phase: next, at: new Date().toISOString(), ...(reason ? { reason: redact(reason).slice(0, 500) } : {}) };
  return { ...state, phase: next, transitions: [...state.transitions, entry] };
}

/** The phase a failure moves a session to, and the exit code the driver then reports. */
function failurePhase(error) {
  if (error instanceof BlockedError || error instanceof GuestRefusedError) return "blocked";
  if (error instanceof InterruptedError || error instanceof GuestLostError) return "interrupted";
  return "failed";
}

function alive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}

/** The lock this process holds, released on every exit path (including signals). */
let heldLock = null;

function releaseLock() {
  if (heldLock === null) return;
  try {
    fs.rmSync(heldLock, { force: true });
  } catch (error) {
    process.stderr.write(`nightwatch-macos-runner: could not release session lock ${heldLock}: ${error.message}\n`);
    process.exitCode = EXIT.failed;
  }
  heldLock = null;
}

/**
 * One driver process per session at a time. A lock held by a live process refuses the request; a lock left by a
 * dead one means that driver crashed mid-operation, which the caller records as a failed session.
 */
async function lockSession(vm, sessionId, op) {
  const file = lockFile(vm, sessionId);
  const body = JSON.stringify({ pid: process.pid, op, at: new Date().toISOString() });
  let crashed = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      await fs.promises.writeFile(file, body, { flag: "wx", mode: 0o600 });
      heldLock = file;
      return crashed;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    const seen = await fs.promises.readFile(file, "utf8").catch(() => "");
    let holder = {};
    try {
      holder = JSON.parse(seen);
    } catch {}
    if (alive(holder.pid)) throw new RequestError(`session ${sessionId} is busy with ${String(holder.op)} in driver process ${String(holder.pid)}; concurrent use is refused`);
    // Take the stale lock over atomically, and only if it is still the one we judged stale.
    const claimed = `${file}.stale.${process.pid}`;
    await fs.promises.rename(file, claimed).catch(() => undefined);
    const taken = await fs.promises.readFile(claimed, "utf8").catch(() => null);
    if (taken !== seen) {
      if (taken !== null) await fs.promises.rename(claimed, file).catch(() => undefined);
      throw new RequestError(`session ${sessionId} is in use by another driver process; concurrent use is refused`);
    }
    await fs.promises.rm(claimed, { force: true });
    crashed = { pid: holder.pid ?? null, op: holder.op ?? "an unknown operation" };
  }
  throw new RequestError(`session ${sessionId} is in use by another driver process; concurrent use is refused`);
}

/**
 * Runs one op on an existing session under its lock. The op sees the session only in an allowed phase; a failure
 * moves the session to blocked, interrupted, or failed (never silently back to a working phase).
 */
async function withSession(request, op, allowed, body) {
  const vm = parseVm(request.vm);
  hex(request.sessionId, SESSION, "sessionId");
  await loadSession(vm, request.sessionId);
  const crashed = await lockSession(vm, request.sessionId, op);
  try {
    let state = await loadSession(vm, request.sessionId);
    if (crashed) {
      state = transition(state, "failed", `driver process ${String(crashed.pid)} crashed during ${crashed.op}`);
      await saveSession(vm, state);
    }
    if (!allowed.includes(state.phase)) {
      const why = `session ${state.sessionId} cannot ${op} in state ${state.phase}`;
      if (state.phase === "failed") throw new FailedSessionError(why);
      if (state.phase === "interrupted") throw new InterruptedError(why);
      if (state.phase === "blocked") throw new BlockedError(why);
      throw new RequestError(why);
    }
    try {
      return await body(vm, state);
    } catch (error) {
      if (signalled || error instanceof RequestError || error instanceof FailedSessionError) throw error;
      const message = error instanceof Error ? error.message : String(error);
      let latest = await loadSession(vm, request.sessionId).catch(() => state);
      const next = failurePhase(error);
      latest = transition(latest, (TRANSITIONS[latest.phase] ?? []).includes(next) || latest.phase === next ? next : "failed", message);
      await saveSession(vm, latest);
      if (!(error instanceof CleanupError) && latest.vmDestroyed !== true) {
        try {
          await saveSession(vm, await teardownAfterFailure(vm, latest));
        } catch (cleanup) {
          throw new CleanupError(`${message}; and the session VM could not be cleaned up: ${cleanup.message}`);
        }
      }
      if (latest.phase === "failed" && exitCodeFor(error) !== EXIT.failed) throw new FailedSessionError(message);
      throw error;
    }
  } finally {
    releaseLock();
  }
}

/**
 * Cleans up after earlier driver processes that died before handing a VM to the host: throwaway preflight VMs and
 * sessions whose `open` never answered. Anything that cannot be cleaned up stops new work, loudly.
 */
async function sweepAbandoned(vm) {
  const root = await stateRoot(vm);
  const problems = [];
  for (const entry of await fs.promises.readdir(path.join(root, "scratch"))) {
    const file = path.join(root, "scratch", entry);
    const record = JSON.parse(await fs.promises.readFile(file, "utf8").catch(() => "{}"));
    if (alive(record.pid) || typeof record.vmName !== "string") continue;
    try {
      await destroyVm(vm, record.vmName);
      await fs.promises.rm(file, { force: true });
    } catch (error) {
      problems.push(`abandoned preflight VM ${record.vmName}: ${error.message}`);
    }
  }
  for (const entry of await fs.promises.readdir(path.join(root, "sessions"))) {
    if (!/^nwvm-[0-9a-f]{32}\.json$/.test(entry)) continue;
    const sessionId = entry.slice(0, -5);
    const state = JSON.parse(await fs.promises.readFile(path.join(root, "sessions", entry), "utf8").catch(() => "{}"));
    if (state.answered === true) continue;
    const holder = JSON.parse(await fs.promises.readFile(lockFile(vm, sessionId), "utf8").catch(() => "{}"));
    if (alive(holder.pid)) continue;
    try {
      if (state.vmDestroyed !== true) await destroyVm(vm, state.vmName);
      await fs.promises.rm(sessionFile(vm, sessionId), { force: true });
      await fs.promises.rm(lockFile(vm, sessionId), { force: true });
    } catch (error) {
      problems.push(`abandoned session ${sessionId}: ${error.message}`);
    }
  }
  if (problems.length > 0) throw new CleanupError(`earlier abandoned VMs could not be cleaned up, so no new VM is started: ${problems.join("; ")}`);
}

/** Tears down the VM of a session after a failure; the session records whether that worked. */
async function teardownAfterFailure(vm, state) {
  try {
    await destroyVm(vm, state.vmName);
    return { ...state, vmDestroyed: true };
  } catch (error) {
    const failed = transition(state, "failed", error.message);
    await saveSession(vm, { ...failed, cleanupError: redact(error.message) });
    throw error;
  }
}

// --- Request validation -------------------------------------------------------------------------------------------

function parseValidationConfig(body, nonce) {
  let config;
  try {
    config = JSON.parse(body);
  } catch {
    throw new RequestError("validation.json is not JSON");
  }
  exactKeys(config, ["schema", "nonce", "candidate", "dependencies", "suites", "timeoutMs", "environment", "network", "home"], "validation.json");
  if (config.schema !== VALIDATION_SCHEMA) throw new RequestError(`validation.json schema must be ${VALIDATION_SCHEMA}`);
  if (config.nonce !== nonce) throw new RequestError("validation.json is not for this session");
  const candidate = exactKeys(config.candidate, ["revision", "tree", "baseRevision", "patchSha256"], "validation.json candidate");
  hex(candidate.revision, HEX40, "candidate revision");
  hex(candidate.tree, HEX40, "candidate tree");
  hex(candidate.baseRevision, HEX40, "candidate base revision");
  hex(candidate.patchSha256, HEX64, "candidate patch hash");
  const dependencies = exactKeys(config.dependencies, ["lockfileSha256", "treeSha256"], "validation.json dependencies");
  for (const key of ["lockfileSha256", "treeSha256"]) if (dependencies[key] !== null) hex(dependencies[key], HEX64, `dependencies ${key}`);
  if (!Array.isArray(config.suites) || config.suites.length < 1 || config.suites.length > SUITES.length) throw new RequestError("validation.json must list the mandatory suites");
  const seen = new Set();
  for (const suite of config.suites) {
    exactKeys(suite, ["script", "command"], "validation.json suite");
    if (!SUITES.includes(suite.script)) throw new RequestError(`suite ${String(suite.script)} is not one of the mandatory suites`);
    if (JSON.stringify(suite.command) !== JSON.stringify(["npm", "run", "--silent", suite.script])) throw new RequestError(`suite ${suite.script} has an unapproved command`);
    if (seen.has(suite.script)) throw new RequestError(`suite ${suite.script} is listed twice`);
    seen.add(suite.script);
  }
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs < 1000 || config.timeoutMs > MAX_TIMEOUT_MS) throw new RequestError("validation.json timeoutMs is out of range");
  if (canonicalJson(config.environment) !== canonicalJson(SUITE_ENVIRONMENT)) throw new RequestError("validation.json environment differs from the fixed suite environment");
  if (config.network !== "none" || config.home !== "disposable") throw new RequestError("validation.json must require no network and a disposable home");
  return config;
}

async function checkBundle(bundle, state) {
  exactKeys(bundle, ["directory", "workspace", "configFile", "workspaceSha256", "configSha256"], "bundle");
  absolutePath(bundle.directory, "bundle.directory");
  if (!/^nwr-[A-Za-z0-9]{6}$/.test(path.basename(bundle.directory))) throw new RequestError("bundle.directory is not a NightWatch staging directory");
  if (bundle.workspace !== "workspace" || bundle.configFile !== "validation.json") throw new RequestError("bundle names unexpected entries");
  hex(bundle.workspaceSha256, HEX64, "bundle.workspaceSha256");
  hex(bundle.configSha256, HEX64, "bundle.configSha256");
  const info = await fs.promises.lstat(bundle.directory).catch(() => null);
  if (!info || info.isSymbolicLink() || !info.isDirectory() || info.uid !== currentUid() || (info.mode & 0o077) !== 0) {
    throw new RequestError("bundle.directory must be a private directory owned by the operator");
  }
  const entries = (await fs.promises.readdir(bundle.directory)).sort();
  if (entries.join(",") !== "validation.json,workspace") throw new RequestError(`bundle holds unexpected entries: ${entries.join(", ")}`);
  const configFile = path.join(bundle.directory, "validation.json");
  const configInfo = await fs.promises.lstat(configFile);
  if (configInfo.isSymbolicLink() || !configInfo.isFile() || configInfo.size > MAX_REQUEST_BYTES) throw new RequestError("validation.json must be a small regular file");
  const body = await fs.promises.readFile(configFile);
  if (sha256(body) !== bundle.configSha256) throw new RequestError("validation.json does not match bundle.configSha256");
  const config = parseValidationConfig(body.toString("utf8"), state.nonce);
  const workspace = path.join(bundle.directory, "workspace");
  const workspaceInfo = await fs.promises.lstat(workspace);
  if (workspaceInfo.isSymbolicLink() || !workspaceInfo.isDirectory()) throw new RequestError("bundle workspace must be a directory");
  const digest = await treeDigest(workspace, "workspace");
  if (digest.problems.length > 0) throw new RequestError(`bundle workspace has entries that may not be transferred: ${digest.problems.slice(0, 5).join(", ")}`);
  if (digest.sha256 !== bundle.workspaceSha256) throw new RequestError("bundle workspace does not match bundle.workspaceSha256 (changed after staging)");
  const modules = path.join(workspace, "node_modules");
  const hasModules = await fs.promises.lstat(modules).then((entry) => entry.isDirectory(), () => false);
  const dependencyDigest = hasModules ? (await treeDigest(modules, "dependencies")).sha256 : null;
  if (dependencyDigest !== config.dependencies.treeSha256) throw new RequestError("bundle node_modules does not match the verified dependency digest");
  return config;
}

/** Everything the guest measured must match what was sent, and the Git transfer must be exactly one commit. */
function transferProblems(measured, bundle, config) {
  const problems = [];
  const history = isRecord(measured.history) ? measured.history : {};
  if ((measured.entries ?? []).join(",") !== "validation.json,workspace") problems.push("the guest bundle holds unexpected entries");
  if (measured.workspaceSha256 !== bundle.workspaceSha256) problems.push("the guest workspace differs from what was sent");
  if ((measured.workspaceProblems ?? []).length > 0) problems.push("the guest workspace holds entries that may not be transferred");
  if (measured.configSha256 !== bundle.configSha256) problems.push("the guest validation.json differs from what was sent");
  if (measured.dependencyTreeSha256 !== config.dependencies.treeSha256) problems.push("the guest node_modules differs from the verified dependency tree");
  if (history.intact !== true) problems.push(`the candidate's Git objects are missing or corrupt (${redact(String(history.detail ?? "")) || "fsck failed"})`);
  if (measured.headRevision !== config.candidate.revision) problems.push(`the guest HEAD is ${String(measured.headRevision)}, not candidate ${config.candidate.revision}`);
  if (measured.headTree !== config.candidate.tree) problems.push("the guest HEAD tree is not the candidate tree");
  const commits = Array.isArray(history.commits) ? history.commits : [];
  if (commits.length !== 1 || commits[0] !== config.candidate.revision) problems.push(`the transfer holds ${commits.length} commits; exactly the candidate commit is allowed`);
  if (!Array.isArray(history.parents) || history.parents.join(",") !== config.candidate.baseRevision) problems.push("the candidate commit's parent is not the approved base revision");
  if (!Array.isArray(history.parentObjectsPresent) || history.parentObjectsPresent.length > 0) problems.push("history beyond the candidate commit was transferred");
  if (!Array.isArray(history.shallow) || history.shallow.join(",") !== config.candidate.revision) problems.push("the transfer is not a shallow single-commit clone");
  if (!Array.isArray(history.remotes) || history.remotes.length > 0) problems.push("the transferred repository names a remote");
  if (!Array.isArray(history.hooks) || history.hooks.length > 0) problems.push("the transferred repository has hooks");
  const refs = Array.isArray(history.refs) ? history.refs : [];
  if (refs.length > 1 || refs.some((ref) => !String(ref).endsWith(` ${config.candidate.revision}`))) problems.push("the transferred repository has refs other than the candidate");
  return problems;
}

// --- Ops ----------------------------------------------------------------------------------------------------------

function selfSha256() {
  return sha256(fs.readFileSync(SELF));
}

function identity(imageDigest) {
  return { id: DRIVER_ID, version: DRIVER_VERSION, kind: "vm", imageDigest };
}

const OPS = {
  async describe(request) {
    exactKeys(request, ["contract", "op", "vm"], "describe request");
    const vm = parseVm(request.vm);
    return {
      contract: CONTRACT,
      identity: identity(await measureImage(vm)),
      platform: { os: "darwin", osVersion: "measured-at-preflight", arch: process.arch },
      capabilities: Object.fromEntries(CAPABILITIES.map((capability) => [capability, true])),
      driver: { id: DRIVER_ID, version: DRIVER_VERSION, sha256: selfSha256() },
    };
  },

  async preflight(request) {
    exactKeys(request, ["contract", "op", "vm", "nonce", "hostWitness", "canaryPath", "protectedPaths", "externalTargets"], "preflight request");
    const vm = parseVm(request.vm);
    hex(request.nonce, NONCE, "nonce");
    const witness = exactKeys(request.hostWitness, ["address", "port"], "hostWitness");
    if (net.isIP(String(witness.address)) === 0 || !Number.isInteger(witness.port) || witness.port < 1 || witness.port > 65535) throw new RequestError("hostWitness is malformed");
    absolutePath(request.canaryPath, "canaryPath");
    if (!Array.isArray(request.protectedPaths) || request.protectedPaths.length > 64) throw new RequestError("protectedPaths must be a list of at most 64 paths");
    request.protectedPaths.forEach((entry) => absolutePath(entry, "protectedPaths entry"));
    if (!Array.isArray(request.externalTargets) || request.externalTargets.length > 16 || request.externalTargets.some((target) => typeof target !== "string" || !/^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$/.test(target))) {
      throw new RequestError("externalTargets must be host:port entries");
    }
    const imageDigest = await measureImage(vm);
    await sweepAbandoned(vm);
    const name = `nwvm-pf-${crypto.randomBytes(12).toString("hex")}`;
    const scratch = path.join(vm.stateDirectory, "scratch", `${name}.json`);
    await fs.promises.writeFile(scratch, JSON.stringify({ pid: process.pid, vmName: name }), { flag: "wx", mode: 0o600 });
    const teardown = async () => {
      await destroyVm(vm, name);
      await fs.promises.rm(scratch, { force: true });
    };
    interruptHook = teardown;
    let probe;
    try {
      await bootVm(vm, name);
      probe = await agent(vm, name, "probe", { session: null, hostWitness: witness, canaryPath: request.canaryPath, protectedPaths: request.protectedPaths, externalTargets: request.externalTargets }, PROBE_TIMEOUT_MS);
    } finally {
      if (!signalled) {
        interruptHook = null;
        await teardown();
      }
    }
    return { nonce: request.nonce, identity: identity(imageDigest), ...probe };
  },

  async open(request) {
    exactKeys(request, ["contract", "op", "vm", "nonce", "runnerId"], "open request");
    const vm = parseVm(request.vm);
    hex(request.nonce, NONCE, "nonce");
    if (request.runnerId !== DRIVER_ID) throw new RequestError(`this driver is ${DRIVER_ID}, not ${String(request.runnerId)}`);
    const root = await stateRoot(vm);
    await sweepAbandoned(vm);
    await fs.promises.writeFile(path.join(root, "nonces", request.nonce), "", { flag: "wx", mode: 0o600 }).catch((error) => {
      throw error.code === "EEXIST" ? new RequestError("this nonce was already used for a session") : error;
    });
    const sessionId = `nwvm-${crypto.randomBytes(16).toString("hex")}`;
    const openedAt = new Date().toISOString();
    let state = {
      sessionId,
      nonce: request.nonce,
      vmName: sessionId,
      imageDigest: await measureImage(vm),
      toolSha256: vm.toolSha256,
      openedAt,
      phase: "created",
      transitions: [{ phase: "created", at: openedAt }],
      answered: false,
      vmDestroyed: false,
      evidenceIssued: false,
      config: null,
      workspace: null,
      started: [],
      suites: [],
    };
    await saveSession(vm, state, true);
    await lockSession(vm, sessionId, "open");
    try {
      interruptHook = sessionInterruptHook(vm, sessionId, true);
      try {
        await bootVm(vm, state.vmName);
        await agent(vm, state.vmName, "prepare", { sessionId, nonce: request.nonce }, 60_000);
        const probe = await agent(
          vm,
          state.vmName,
          "probe",
          { session: { sessionId, nonce: request.nonce }, hostWitness: null, canaryPath: null, protectedPaths: sessionProtectedPaths(vm), externalTargets: SESSION_EXTERNAL_TARGETS },
          PROBE_TIMEOUT_MS,
        );
        const problems = isolationProblems(probe);
        if (problems.length > 0) throw new BlockedError(`the session VM failed its own isolation preflight: ${problems.join("; ")}`);
      } catch (error) {
        if (signalled) throw error;
        interruptHook = null;
        const message = error instanceof Error ? error.message : String(error);
        const blocked = error instanceof BlockedError || error instanceof GuestLostError || error instanceof GuestRefusedError;
        state = transition(state, blocked ? "blocked" : "failed", message);
        await saveSession(vm, state);
        try {
          await teardownAfterFailure(vm, state);
        } catch (cleanup) {
          throw new CleanupError(`${message}; and the session VM could not be cleaned up: ${cleanup.message}`);
        }
        await fs.promises.rm(sessionFile(vm, sessionId), { force: true });
        throw blocked ? new BlockedError(message) : error;
      }
      interruptHook = null;
      state = { ...transition(state, "preflighted", "the session VM passed its own isolation probes"), answered: true };
      await saveSession(vm, state);
      return { sessionId };
    } finally {
      releaseLock();
    }
  },

  async receive(request) {
    exactKeys(request, ["contract", "op", "vm", "sessionId", "bundle"], "receive request");
    return withSession(request, "receive", ["preflighted"], async (vm, state) => {
      interruptHook = sessionInterruptHook(vm, state.sessionId, false);
      let config;
      try {
        config = await checkBundle(request.bundle, state);
      } catch (error) {
        throw error instanceof RequestError ? new BlockedError(`the bundle was refused: ${error.message}`) : error;
      }
      const archive = cp.spawn("/usr/bin/tar", ["-c", "-f", "-", "--no-mac-metadata", "--no-xattrs", "--no-acls", "--no-fflags", "-C", request.bundle.directory, "validation.json", "workspace"], {
        env: { PATH: HOST_PATH, COPYFILE_DISABLE: "1", LANG: "C", LC_ALL: "C" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      active.add(archive);
      const archived = new Promise((done) => archive.on("close", (code) => done(code)));
      const extracted = await tool(vm, VM.exec(state.vmName, ["/usr/bin/tar", "-x", "-f", "-", "-C", path.join(GUEST_ROOT, "bundle")]), { stdinFrom: archive.stdout, timeoutMs: 20 * 60_000 });
      const archiveCode = await archived;
      active.delete(archive);
      if (archiveCode !== 0 || extracted.code !== 0) throw new GuestLostError(`copying the bundle into the VM failed (archive ${String(archiveCode)}, extract ${String(extracted.code)})`);
      const measured = await agent(vm, state.vmName, "verify", { sessionId: state.sessionId, nonce: state.nonce }, 10 * 60_000);
      const problems = transferProblems(measured, request.bundle, config);
      if (problems.length > 0) throw new BlockedError(`transfer verification failed: ${problems.join("; ")}`);
      const report = {
        nonce: state.nonce,
        sessionId: state.sessionId,
        workspaceSha256: measured.workspaceSha256,
        configSha256: measured.configSha256,
        headRevision: measured.headRevision,
        headTree: measured.headTree,
        dependencyTreeSha256: measured.dependencyTreeSha256,
      };
      const suites = config.suites.map((suite) => suite.script);
      const received = { ...state, config: { candidate: config.candidate, dependencies: config.dependencies, suites, timeoutMs: config.timeoutMs }, workspace: report };
      interruptHook = null;
      await saveSession(vm, transition(received, "executing", "the candidate verified inside the session VM"));
      return report;
    });
  },

  async run(request) {
    exactKeys(request, ["contract", "op", "vm", "sessionId", "script", "timeoutMs"], "run request");
    return withSession(request, "run", ["executing"], async (vm, current) => {
      let state = current;
      const script = request.script;
      if (typeof script !== "string" || !SUITES.includes(script)) throw new RequestError(`${String(script)} is not one of the mandatory suites`);
      if (!state.config.suites.includes(script)) throw new RequestError(`${script} was not transferred for this session`);
      if (state.started.includes(script)) throw new RequestError(`${script} already ran in this session`);
      if (!Number.isInteger(request.timeoutMs) || request.timeoutMs < 1000 || request.timeoutMs > state.config.timeoutMs) throw new RequestError("timeoutMs is out of range for this session");
      state = { ...state, started: [...state.started, script] };
      await saveSession(vm, state);
      const startedAt = new Date().toISOString();
      // The VM is gone or unreachable: record the interruption, then make sure the VM really is torn down.
      const interrupted = async (detail) => {
        state = transition(state, "interrupted", detail);
        await saveSession(vm, state);
        await teardownAfterFailure(vm, state).then((torn) => saveSession(vm, torn));
        return { script, exitCode: null, timedOut: false, interrupted: true, detail: redact(detail), stdout: "", stderr: "", startedAt, completedAt: new Date().toISOString() };
      };
      interruptHook = sessionInterruptHook(vm, state.sessionId, false);
      let result;
      try {
        result = await agent(vm, state.vmName, "run", { sessionId: state.sessionId, nonce: state.nonce, script, timeoutMs: request.timeoutMs }, request.timeoutMs + 60_000);
      } catch (error) {
        if (signalled || !(error instanceof GuestLostError)) throw error;
        interruptHook = null;
        return interrupted(error.message);
      }
      interruptHook = null;
      if (result.script !== script || (result.exitCode === null && result.timedOut !== true)) {
        return interrupted(result.failure ? `the suite could not run: ${result.failure}` : `the suite ended by signal ${String(result.signal)}`);
      }
      const stdout = redact(result.stdout);
      const stderr = redact(result.stderr);
      const entry = {
        script,
        command: ["npm", "run", "--silent", script],
        exitCode: result.exitCode,
        timedOut: result.timedOut === true,
        durationMs: Math.max(0, Date.parse(result.completedAt) - Date.parse(result.startedAt)),
        outputSha256: sha256(`${stdout}\0${stderr}`),
        startedAt: result.startedAt,
        completedAt: result.completedAt,
        cleanup: result.cleanup === "clean" ? "clean" : "failed",
      };
      state = { ...state, suites: [...state.suites, entry] };
      await saveSession(vm, state);
      if (entry.cleanup !== "clean") throw new SuiteCleanupError(`${script} left processes in the session VM that could not be stopped`);
      return { script, exitCode: entry.exitCode, timedOut: entry.timedOut, stdout, stderr, startedAt: entry.startedAt, completedAt: entry.completedAt, cleanup: entry.cleanup };
    });
  },

  async finish(request) {
    exactKeys(request, ["contract", "op", "vm", "sessionId"], "finish request");
    return withSession(request, "finish", ["executing", "interrupted", "failed"], async (vm, current) => {
      if (current.evidenceIssued) throw new RequestError(`evidence was already issued for session ${current.sessionId}`);
      if (current.config === null || current.workspace === null) throw new RequestError(`session ${current.sessionId} never received a candidate, so it has no evidence`);
      const allRan = current.config.suites.every((script) => current.suites.some((entry) => entry.script === script));
      const clean = current.suites.every((entry) => entry.cleanup === "clean");
      let state = current;
      if (state.phase === "executing") {
        state = allRan && clean ? transition(state, "completed", "every transferred suite ran") : transition(state, "failed", "the session finished before every transferred suite ran cleanly");
      }
      state = { ...state, evidenceIssued: true };
      await saveSession(vm, state);
      return seal({
        schema: RUNNER_EVIDENCE_SCHEMA,
        nonce: state.nonce,
        sessionId: state.sessionId,
        runner: identity(state.imageDigest),
        driverSha256: selfSha256(),
        vmToolSha256: state.toolSha256,
        candidate: { revision: state.config.candidate.revision, tree: state.config.candidate.tree, patchSha256: state.config.candidate.patchSha256 },
        workspaceSha256: state.workspace.workspaceSha256,
        dependencyTreeSha256: state.workspace.dependencyTreeSha256,
        suites: state.suites,
        startedAt: state.openedAt,
        completedAt: new Date().toISOString(),
        completed: state.phase === "completed",
        phase: state.phase,
      });
    });
  },

  async destroy(request) {
    exactKeys(request, ["contract", "op", "vm", "sessionId"], "destroy request");
    return withSession(request, "destroy", Object.keys(TRANSITIONS), async (vm, state) => {
      if (state.vmDestroyed !== true) {
        try {
          await destroyVm(vm, state.vmName);
        } catch (error) {
          await saveSession(vm, { ...transition(state, "failed", error.message), cleanupError: redact(error.message) });
          throw error;
        }
      }
      await fs.promises.rm(sessionFile(vm, state.sessionId));
      return { destroyed: true, sessionId: state.sessionId, phase: state.phase };
    });
  },
};

class SuiteCleanupError extends Error {}

const SESSION_EXTERNAL_TARGETS = ["1.1.1.1:443", "registry.npmjs.org:443", "api.github.com:443", "sonarcloud.io:443"];

/** Host paths the session VM must not see; the host's own witness and canary are only available at `preflight`. */
function sessionProtectedPaths(vm) {
  return [...new Set([os.homedir(), vm.stateDirectory, path.dirname(SELF)])];
}

/** The isolation the session's own VM must show before it may receive a candidate. */
function isolationProblems(probe) {
  const problems = [];
  const platform = isRecord(probe.platform) ? probe.platform : {};
  if (platform.os !== "darwin") problems.push(`the guest runs ${String(platform.os)}, not macOS`);
  if (platform.arch !== process.arch) problems.push(`the guest is ${String(platform.arch)}, not ${process.arch}`);
  if (probe.nestedSeatbelt?.ok !== true) problems.push("nested Seatbelt is unavailable in the guest");
  if (probe.privateLoopback?.ok !== true || probe.privateLoopback?.hostWitnessReached !== false) problems.push("the guest has no private loopback");
  if (probe.disposableHome?.ok !== true || probe.disposableHome?.approvalHomePresent !== false) problems.push("the guest home is not fresh, empty, and free of NightWatch approvals");
  const attempts = Array.isArray(probe.externalNetwork?.attempts) ? probe.externalNetwork.attempts : [];
  if (probe.externalNetwork?.blocked !== true || attempts.length !== SESSION_EXTERNAL_TARGETS.length || attempts.some((attempt) => attempt.result === "connected")) {
    problems.push("the guest reached external hosts");
  }
  if (!Array.isArray(probe.hostPaths) || probe.hostPaths.some((entry) => entry.accessible !== false)) problems.push("host paths are visible in the guest");
  if (!Array.isArray(probe.credentialFiles) || probe.credentialFiles.length > 0) problems.push("credential files are present in the guest");
  return problems;
}

/** Op-specific cleanup for a signal: set by an op while it owns a VM, cleared once the VM is handed over. */
let interruptHook = null;
let signalled = false;

/** On a signal: record the interruption, tear the session's VM down, and drop the session if `open` never answered. */
function sessionInterruptHook(vm, sessionId, unanswered) {
  return async (signal) => {
    let state = await loadSession(vm, sessionId).catch(() => null);
    if (state === null) return;
    if ((TRANSITIONS[state.phase] ?? []).includes("interrupted")) state = transition(state, "interrupted", `the driver was interrupted by ${signal}`);
    await saveSession(vm, state, false, true);
    if (state.vmDestroyed === true) return;
    try {
      await destroyVm(vm, state.vmName);
    } catch (error) {
      await saveSession(vm, { ...transition(state, "failed", error.message), cleanupError: redact(error.message) }, false, true);
      throw error;
    }
    if (unanswered) await fs.promises.rm(sessionFile(vm, sessionId), { force: true });
    else await saveSession(vm, { ...state, vmDestroyed: true }, false, true);
  };
}

/** Stops this driver's own children: politely, then for good. Returns how many would not die. */
async function stopChildren() {
  for (const child of active) child.kill("SIGTERM");
  for (let waited = 0; active.size > 0 && waited < 3000; waited += 100) await sleep(100);
  for (const child of active) child.kill("SIGKILL");
  for (let waited = 0; active.size > 0 && waited < 2000; waited += 100) await sleep(100);
  return active.size;
}

const SIGNAL_CLEANUP_MS = 150_000;

async function onSignal(signal) {
  if (signalled) return;
  signalled = true;
  const problems = [];
  const deadline = setTimeout(() => {
    process.stderr.write(`nightwatch-macos-runner: interrupted by ${signal}; cleanup did not finish within ${SIGNAL_CLEANUP_MS} ms\n`);
    process.exit(EXIT.failed);
  }, SIGNAL_CLEANUP_MS);
  const survivors = await stopChildren();
  if (survivors > 0) problems.push(`${survivors} driver child processes would not stop`);
  try {
    await interruptHook?.(signal);
  } catch (error) {
    problems.push(redact(error instanceof Error ? error.message : String(error)));
  }
  releaseLock();
  clearTimeout(deadline);
  if (problems.length > 0) {
    process.stderr.write(`nightwatch-macos-runner: interrupted by ${signal}; cleanup failed: ${problems.join("; ")}\n`);
    process.exit(EXIT.failed);
  }
  process.stderr.write(`nightwatch-macos-runner: interrupted by ${signal}; cleaned up\n`);
  process.exit(EXIT.interrupted);
}

function exitCodeFor(error) {
  if (error instanceof RequestError) return EXIT.refused;
  if (error instanceof BlockedError || error instanceof GuestRefusedError) return EXIT.blocked;
  if (error instanceof InterruptedError || error instanceof GuestLostError) return EXIT.interrupted;
  return EXIT.failed;
}

async function readRequest() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_REQUEST_BYTES) throw new RequestError("the request is too large");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new RequestError("the request is not JSON");
  }
}

async function main() {
  const op = process.argv[2];
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(signal, () => void onSignal(signal));
  try {
    if (process.argv.length !== 3 || !Object.hasOwn(OPS, op)) throw new RequestError(`usage: nightwatch-macos-runner <${Object.keys(OPS).join("|")}>`);
    const request = await readRequest();
    if (!isRecord(request) || request.contract !== CONTRACT || request.op !== op) throw new RequestError(`the request must be a ${CONTRACT} ${op} request`);
    const answer = await OPS[op](request);
    if (signalled) return;
    process.stdout.write(`${JSON.stringify(answer)}\n`);
  } catch (error) {
    if (signalled) return;
    process.stderr.write(`nightwatch-macos-runner: ${redact(error instanceof Error ? error.message : String(error))}\n`);
    process.exitCode = exitCodeFor(error);
  } finally {
    if (!signalled) {
      releaseLock();
      if (active.size > 0) {
        const outlived = active.size;
        const survivors = await stopChildren();
        process.stderr.write(`nightwatch-macos-runner: ${outlived} driver child processes outlived ${String(op)}${survivors > 0 ? `, and ${survivors} would not stop` : " and had to be killed"}\n`);
        process.exitCode = EXIT.failed;
      }
    }
  }
}

await main();
