#!/usr/bin/env node
/**
 * NightWatch UTM guest agent: runs inside the pinned macOS template image as a root LaunchDaemon and executes the
 * runner driver's guest commands delivered through the VirtioFS mailbox (see runner/nightwatch-utm-tool.mjs and
 * docs/runners/utm-adapter.md).
 *
 * It accepts only the driver's three fixed command lines, verifies each request's stdin length and hash before
 * running anything, runs every command as the dedicated unprivileged runner user (never root), returns stdout,
 * stderr, and the exit code, honours the host's cancel marker, and after every request kills and confirms gone every
 * process of the runner user. It keeps the share mounted only under a root-only directory and refuses all requests
 * whenever it cannot confirm that (the host reports such a guest as blocked).
 *
 *   node nightwatch-utm-guest-agent.mjs --mailbox <root-only mount point> --run-as <user> --virtiofs-tag <tag>
 */
import cp from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROTOCOL = "nightwatch-utm-mailbox/v1";
/** The driver's private tree. This agent creates it at boot, owned by the runner user, in root-only /private/var. */
const GUEST_ROOT = "/private/var/nightwatch";
const AGENT_ARGV = ["/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "/usr/local/bin/node", "--input-type=module", "-"];
const ALLOWED_EXEC = [["/usr/bin/true"], AGENT_ARGV, ["/usr/bin/tar", "-x", "-f", "-", "-C", `${GUEST_ROOT}/bundle`]];
const BASE_ENV = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LANG: "C", LC_ALL: "C" };
const MAX_REQUEST = 64 * 1024;
const MAX_STDIN = 8 * 1024 * 1024 * 1024;
const MAX_AGENT_SOURCE = 4 * 1024 * 1024;
const MAX_STDOUT = 64 * 1024 * 1024;
const MAX_STDERR = 1024 * 1024;
const BACKSTOP_MS = 7 * 60 * 60_000;
const HEARTBEAT_MS = 2_000;
const ISOLATION_CHECK_MS = 5_000;
const CANCEL_GRACE_MS = 5_000;

class RefusedRequest extends Error {}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sameArgv(a, b) {
  return a.length === b.length && a.every((part, index) => part === b[index]);
}

const sleep = (ms) => new Promise((wake) => setTimeout(wake, ms));

/** Opens a mailbox file without following links or blocking on FIFOs; null when absent. */
function openRegular(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new RefusedRequest(`${path.basename(file)} cannot be opened safely (${error.code})`);
  }
  const info = fs.fstatSync(fd);
  if (!info.isFile()) {
    fs.closeSync(fd);
    throw new RefusedRequest(`${path.basename(file)} is not a regular file`);
  }
  return { fd, size: info.size };
}

function readSmall(file, max) {
  const opened = openRegular(file);
  if (opened === null) return null;
  try {
    if (opened.size > max) throw new RefusedRequest(`${path.basename(file)} is too large`);
    const buffer = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < opened.size) {
      const read = fs.readSync(opened.fd, buffer, offset, opened.size - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    return buffer.subarray(0, offset);
  } finally {
    fs.closeSync(opened.fd);
  }
}

function hashFd(fd) {
  const hash = crypto.createHash("sha256");
  const buffer = Buffer.alloc(1024 * 1024);
  let position = 0;
  for (let read; (read = fs.readSync(fd, buffer, 0, buffer.length, position)) > 0; position += read) hash.update(buffer.subarray(0, read));
  return { sha256: hash.digest("hex"), bytes: position };
}

function writeAtomically(directory, name, body) {
  const temporary = path.join(directory, `.${name}.${crypto.randomBytes(6).toString("hex")}.tmp`);
  fs.writeFileSync(temporary, body, { flag: "wx", mode: 0o600 });
  fs.renameSync(temporary, path.join(directory, name));
}

// --- Isolation of the share (strict mode) -------------------------------------------------------------------------

function listVirtiofsMounts() {
  const listed = cp.spawnSync("/sbin/mount", [], { encoding: "utf8", env: BASE_ENV, timeout: 10_000 });
  if (listed.status !== 0) return null;
  const mounts = [];
  for (const line of listed.stdout.split("\n")) {
    const match = /^(.+) on (.+) \(([^)]*)\)$/.exec(line);
    if (match && match[3].split(",")[0].trim() === "virtiofs") mounts.push({ device: match[1], on: match[2] });
  }
  return mounts;
}

/** Unmounts the share wherever else it appears (for example UTM's automount) and mounts it at the root-only path. */
function ensureMount(tag, mailbox) {
  const mounts = listVirtiofsMounts() ?? [];
  for (const mount of mounts.filter((entry) => entry.on !== mailbox)) {
    if (cp.spawnSync("/sbin/umount", [mount.on], { env: BASE_ENV, timeout: 30_000 }).status !== 0) {
      cp.spawnSync("/sbin/umount", ["-f", mount.on], { env: BASE_ENV, timeout: 30_000 });
    }
  }
  if (!mounts.some((entry) => entry.on === mailbox)) {
    try {
      fs.mkdirSync(mailbox, { mode: 0o700 });
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    cp.spawnSync("/sbin/mount", ["-t", "virtiofs", "-o", "nosuid,nodev,noexec", tag, mailbox], { env: BASE_ENV, timeout: 30_000 });
  }
}

/** Why the share is not confined to root right now; empty means it is. */
function isolationProblems(mailbox) {
  const problems = [];
  const parent = path.dirname(mailbox);
  const info = fs.lstatSync(parent, { throwIfNoEntry: false });
  if (!info || info.isSymbolicLink() || !info.isDirectory() || info.uid !== 0 || (info.mode & 0o077) !== 0) {
    problems.push(`${parent} must be a root-owned 0700 directory so the runner user cannot reach the mailbox`);
  }
  const mounts = listVirtiofsMounts();
  if (mounts === null) problems.push("the mount table could not be read");
  else if (mounts.length !== 1 || mounts[0].on !== mailbox) {
    problems.push(`the shared directory must be mounted once, at ${mailbox}; found: ${mounts.map((entry) => entry.on).join(", ") || "none"}`);
  }
  return problems;
}

// --- The driver's private tree and programs ----------------------------------------------------------------------

/**
 * Why the macOS ACL of `target` lets someone change it, whatever its mode bits say: any `allow` entry granting a
 * write, delete, or re-permission right. `deny` entries only take rights away. Output that is not exactly a mode
 * line and numbered entries counts as unreadable, and an unreadable ACL counts as a problem.
 */
function aclProblems(target) {
  const listed = cp.spawnSync("/bin/ls", ["-lde", target], { encoding: "utf8", env: BASE_ENV, timeout: 10_000 });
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
 * Creates `root` for `owner` (mode 0700) when it is missing, then returns why it is not that user's empty, private
 * directory inside a directory nobody but root (or this agent) can write, by mode bits or ACLs; empty means it is.
 * Run once at boot, before any request: a fresh clone holds nothing there yet.
 */
export function prepareGuestRoot(root, owner) {
  const parent = path.dirname(root);
  const parentInfo = fs.lstatSync(parent, { throwIfNoEntry: false });
  if (!parentInfo || parentInfo.isSymbolicLink() || !parentInfo.isDirectory() || ![0, process.getuid()].includes(parentInfo.uid) || (parentInfo.mode & 0o022) !== 0) {
    return [`${parent} must be a directory only root can write, so nobody else can create or replace ${root}`];
  }
  const parentAcl = aclProblems(parent);
  if (parentAcl.length > 0) return parentAcl;
  try {
    if (!fs.lstatSync(root, { throwIfNoEntry: false })) {
      fs.mkdirSync(root, { mode: 0o700 });
      fs.chownSync(root, owner.uid, owner.gid);
    }
    const info = fs.lstatSync(root);
    if (info.isSymbolicLink() || !info.isDirectory() || info.uid !== owner.uid || (info.mode & 0o777) !== 0o700) return [`${root} must be a directory owned by uid ${owner.uid} with mode 0700`];
    const rootAcl = aclProblems(root);
    if (rootAcl.length > 0) return rootAcl;
    if (fs.readdirSync(root).length > 0) return [`${root} is not empty, so this VM is not a fresh clone`];
  } catch (error) {
    return [`${root} could not be prepared (${error.code ?? error.message})`];
  }
  return [];
}

/** Why `file` (resolved) or a directory above it could be replaced by anyone but root, by mode bits or ACLs; empty when it cannot. */
function notRootOnly(file) {
  let current;
  try {
    current = fs.realpathSync(file);
  } catch {
    return [`${file} does not exist`];
  }
  for (; ; current = path.dirname(current)) {
    const info = fs.lstatSync(current);
    if (info.uid !== 0 || (info.mode & 0o022) !== 0) return [`${current} must be owned by root and writable by nobody else`];
    const acl = aclProblems(current);
    if (acl.length > 0) return acl;
    if (current === path.dirname(current)) return [];
  }
}

// --- Processes ----------------------------------------------------------------------------------------------------

function groupAlive(pgid) {
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}

function killGroup(pgid, signal) {
  try {
    process.kill(-pgid, signal);
  } catch {}
}

function userProcesses(uid) {
  const listed = cp.spawnSync("/bin/ps", ["-axo", "pid=,uid="], { encoding: "utf8", env: BASE_ENV, timeout: 10_000 });
  if (listed.status !== 0) return null;
  return listed.stdout
    .split("\n")
    .map((line) => line.trim().split(/\s+/).map(Number))
    .filter(([pid, owner]) => Number.isInteger(pid) && pid > 1 && owner === uid)
    .map(([pid]) => pid);
}

/** Kills what is left of a request: its process group, and in strict mode every process of the runner user. */
async function reap(pgid, runAs) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    if (pgid !== undefined) killGroup(pgid, "SIGKILL");
    let left = pgid !== undefined && groupAlive(pgid) ? [pgid] : [];
    if (runAs) {
      const pids = userProcesses(runAs.uid);
      if (pids === null) return { cleanup: "failed", reason: "the process list could not be read" };
      for (const pid of pids) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {}
      }
      left = [...left, ...pids];
    }
    if (left.length === 0) return { cleanup: "clean", reason: null };
    await sleep(100);
  }
  return { cleanup: "failed", reason: "processes survived SIGKILL" };
}

// --- Requests -----------------------------------------------------------------------------------------------------

function parseRequest(body, id) {
  let request;
  try {
    request = JSON.parse(body.toString("utf8"));
  } catch {
    throw new RefusedRequest("the request is not JSON");
  }
  const keys = ["protocol", "id", "argv", "stdinBytes", "stdinSha256"];
  if (!isRecord(request) || Object.keys(request).length !== keys.length || keys.some((key) => !(key in request))) throw new RefusedRequest(`the request must have exactly: ${keys.join(", ")}`);
  if (request.protocol !== PROTOCOL || request.id !== id) throw new RefusedRequest("the request is not for this mailbox entry");
  if (!Array.isArray(request.argv) || !request.argv.every((part) => typeof part === "string") || !ALLOWED_EXEC.some((allowed) => sameArgv(allowed, request.argv))) {
    throw new RefusedRequest("the command is not one of the runner driver's fixed guest commands");
  }
  if (!Number.isInteger(request.stdinBytes) || request.stdinBytes < 0 || request.stdinBytes > MAX_STDIN) throw new RefusedRequest("stdinBytes is out of range");
  if (typeof request.stdinSha256 !== "string" || !/^[0-9a-f]{64}$/.test(request.stdinSha256)) throw new RefusedRequest("stdinSha256 is malformed");
  if (sameArgv(request.argv, AGENT_ARGV) && request.stdinBytes > MAX_AGENT_SOURCE) throw new RefusedRequest("the agent source is too large");
  return request;
}

/** A capped, hashed sink for one output stream. `kill` is called once when an over-limit stream must stop the command. */
function sink(file, max, onOverflow) {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  let overflowed = false;
  return {
    push(chunk) {
      const room = max - bytes;
      const kept = room >= chunk.length ? chunk : chunk.subarray(0, Math.max(room, 0));
      if (kept.length > 0) {
        fs.writeSync(fd, kept);
        hash.update(kept);
        bytes += kept.length;
      }
      if (kept.length < chunk.length && !overflowed) {
        overflowed = true;
        onOverflow?.();
      }
    },
    close() {
      fs.closeSync(fd);
      return { bytes, sha256: hash.digest("hex"), overflowed };
    },
  };
}

/**
 * Runs the guest agent until stopped. `simulatedForTests` disables the root, runner-user, mount, and root-owned
 * program checks, prepares `guestRoot` for the current user instead of GUEST_ROOT for the runner user, and allows the
 * `mapArgv`/`mapAgentSource` hooks; it exists only for offline tests on the host and is never reachable from the
 * command line.
 */
export async function runGuestAgent(options) {
  const { mailbox, runAs = null, virtiofsTag = null, simulatedForTests = false, pollMs = 250 } = options;
  const mapArgv = simulatedForTests && options.mapArgv ? options.mapArgv : (argv) => argv;
  const mapAgentSource = simulatedForTests && options.mapAgentSource ? options.mapAgentSource : null;
  const log = options.log ?? ((message) => process.stderr.write(`nightwatch-utm-guest-agent: ${message}\n`));
  if (typeof mailbox !== "string" || !path.isAbsolute(mailbox) || path.normalize(mailbox) !== mailbox) throw new Error("--mailbox must be a normalized absolute path");
  if (!simulatedForTests) {
    if (typeof process.getuid !== "function" || process.getuid() !== 0) throw new Error("the guest agent must run as root (it drops to the runner user for every command)");
    if (!runAs || !Number.isInteger(runAs.uid) || runAs.uid <= 0 || !Number.isInteger(runAs.gid) || runAs.gid <= 0) throw new Error("--run-as must name an existing non-root user");
    if (typeof virtiofsTag !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(virtiofsTag)) throw new Error("--virtiofs-tag must be a VirtioFS tag");
  } else if (typeof options.guestRoot !== "string" || !path.isAbsolute(options.guestRoot)) {
    throw new Error("the simulated guest needs an absolute guestRoot");
  }
  const bootProblems = simulatedForTests
    ? prepareGuestRoot(options.guestRoot, { uid: process.getuid(), gid: process.getgid() })
    : [...prepareGuestRoot(GUEST_ROOT, runAs), ...notRootOnly(process.execPath), ...notRootOnly(AGENT_ARGV[5])];
  if (bootProblems.length > 0) log(`refusing requests: ${bootProblems.join("; ")}`);

  const bootId = crypto.randomBytes(16).toString("hex");
  let token = null;
  let leaseProblem = null;
  let isolation = simulatedForTests ? { ok: bootProblems.length === 0, problems: bootProblems } : { ok: false, problems: ["not checked yet"] };
  const stop = new AbortController();
  const processed = new Set();
  const running = new Set();

  const checkIsolation = () => {
    if (simulatedForTests) return;
    try {
      ensureMount(virtiofsTag, mailbox);
    } catch (error) {
      log(`could not arrange the mailbox mount: ${error.message}`);
    }
    const problems = [...isolationProblems(mailbox), ...bootProblems];
    isolation = { ok: problems.length === 0, problems };
    if (problems.length > 0) log(`refusing requests: ${problems.join("; ")}`);
  };

  const readLease = () => {
    try {
      const body = readSmall(path.join(mailbox, "lease.json"), MAX_REQUEST);
      if (body === null) return;
      const lease = JSON.parse(body.toString("utf8"));
      if (!isRecord(lease) || lease.protocol !== PROTOCOL || typeof lease.token !== "string" || !/^[0-9a-f]{32}$/.test(lease.token)) return;
      if (token === null) token = lease.token;
      else if (lease.token !== token) leaseProblem = "the host lease changed during this boot";
    } catch {}
  };

  const heartbeat = () => {
    if (token === null) return;
    const problems = [...isolation.problems, ...(leaseProblem ? [leaseProblem] : [])];
    try {
      writeAtomically(mailbox, "hello.json", JSON.stringify({ protocol: PROTOCOL, token, bootId, pid: process.pid, isolation: { ok: problems.length === 0, problems } }));
    } catch (error) {
      log(`could not write the heartbeat: ${error.message}`);
    }
  };

  const execute = async (id, request, stdinPath, responseDir) => {
    const cancelPath = path.join(mailbox, `cancel-${id}`);
    let stdinFd = fs.openSync(stdinPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const isAgent = sameArgv(request.argv, AGENT_ARGV);
    if (isAgent && mapAgentSource) {
      const source = fs.readFileSync(stdinFd, "utf8");
      fs.closeSync(stdinFd);
      const mapped = path.join(responseDir, ".stdin");
      fs.writeFileSync(mapped, mapAgentSource(source), { flag: "wx", mode: 0o600 });
      stdinFd = fs.openSync(mapped, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    }
    const argv = mapArgv(request.argv);
    let child;
    let overflow = false;
    let cancelled = false;
    let backstop = false;
    const stop = (signal) => child?.pid !== undefined && killGroup(child.pid, signal);
    const stdout = sink(path.join(responseDir, "stdout"), MAX_STDOUT, () => {
      overflow = true;
      stop("SIGKILL");
    });
    const stderr = sink(path.join(responseDir, "stderr"), MAX_STDERR, null);
    const outcome = await new Promise((done) => {
      try {
        child = cp.spawn(argv[0], argv.slice(1), {
          cwd: "/",
          env: BASE_ENV,
          detached: true,
          stdio: [stdinFd, "pipe", "pipe"],
          ...(runAs && !simulatedForTests ? { uid: runAs.uid, gid: runAs.gid } : {}),
        });
      } catch (error) {
        done({ code: null, signal: null, failure: error.message });
        return;
      }
      running.add(child.pid);
      const watcher = setInterval(() => {
        if (!cancelled && fs.lstatSync(cancelPath, { throwIfNoEntry: false })) {
          cancelled = true;
          stop("SIGTERM");
          setTimeout(() => stop("SIGKILL"), CANCEL_GRACE_MS).unref();
        }
      }, pollMs);
      const timer = setTimeout(() => {
        backstop = true;
        stop("SIGKILL");
      }, BACKSTOP_MS);
      child.stdout.on("data", (chunk) => stdout.push(chunk));
      child.stderr.on("data", (chunk) => stderr.push(chunk));
      child.on("error", (error) => {
        clearInterval(watcher);
        clearTimeout(timer);
        done({ code: null, signal: null, failure: error.message });
      });
      child.on("close", (code, signal) => {
        clearInterval(watcher);
        clearTimeout(timer);
        done({ code, signal, failure: null });
      });
    });
    fs.closeSync(stdinFd);
    const cleaned = await reap(child?.pid, simulatedForTests ? null : runAs);
    if (child?.pid !== undefined) running.delete(child.pid);
    fs.rmSync(path.join(responseDir, ".stdin"), { force: true });
    const out = stdout.close();
    const err = stderr.close();
    const status = overflow ? "overflow" : cancelled ? "cancelled" : backstop ? "timeout" : outcome.failure ? "signaled" : outcome.signal ? "signaled" : "exited";
    return {
      status,
      exitCode: status === "exited" ? outcome.code : null,
      signal: outcome.signal ?? null,
      stdoutBytes: out.bytes,
      stdoutSha256: out.sha256,
      stderrBytes: err.bytes,
      stderrSha256: err.sha256,
      cleanup: cleaned.cleanup,
      reason: outcome.failure ?? cleaned.reason,
    };
  };

  const processRequest = async (id) => {
    processed.add(id);
    const requestDir = path.join(mailbox, `req-${id}`);
    const responseDir = path.join(mailbox, `.res-${id}.tmp`);
    fs.mkdirSync(responseDir, { mode: 0o700 });
    let result;
    try {
      const dirInfo = fs.lstatSync(requestDir);
      if (dirInfo.isSymbolicLink() || !dirInfo.isDirectory()) throw new RefusedRequest("the request is not a directory");
      const body = readSmall(path.join(requestDir, "request.json"), MAX_REQUEST);
      if (body === null) throw new RefusedRequest("the request has no request.json");
      const request = parseRequest(body, id);
      const stdinPath = path.join(requestDir, "stdin");
      const opened = openRegular(stdinPath);
      if (opened === null) throw new RefusedRequest("the request has no stdin");
      try {
        const measured = hashFd(opened.fd);
        if (opened.size !== request.stdinBytes || measured.bytes !== request.stdinBytes || measured.sha256 !== request.stdinSha256) throw new RefusedRequest("stdin does not match the request's length and hash");
      } finally {
        fs.closeSync(opened.fd);
      }
      if (!isolation.ok || leaseProblem) throw new RefusedRequest(`the guest is unsafe: ${[...isolation.problems, ...(leaseProblem ? [leaseProblem] : [])].join("; ")}`);
      if (fs.lstatSync(path.join(mailbox, `cancel-${id}`), { throwIfNoEntry: false })) throw new RefusedRequest("the request was cancelled before it started");
      result = await execute(id, request, stdinPath, responseDir);
    } catch (error) {
      if (!(error instanceof RefusedRequest)) log(`request ${id} failed: ${error.message}`);
      for (const name of ["stdout", "stderr"]) fs.writeFileSync(path.join(responseDir, name), "", { flag: "w", mode: 0o600 });
      result = {
        status: "refused",
        exitCode: null,
        signal: null,
        stdoutBytes: 0,
        stdoutSha256: sha256(""),
        stderrBytes: 0,
        stderrSha256: sha256(""),
        cleanup: "clean",
        reason: error instanceof Error ? error.message : String(error),
      };
    }
    fs.writeFileSync(path.join(responseDir, "result.json"), JSON.stringify({ protocol: PROTOCOL, id, bootId, ...result }), { flag: "wx", mode: 0o600 });
    fs.renameSync(responseDir, path.join(mailbox, `res-${id}`));
  };

  const shutdown = () => {
    if (stop.signal.aborted) return;
    stop.abort();
    // SIGTERM first so the driver's agent can stop the suite process groups it created, then SIGKILL.
    for (const pgid of running) killGroup(pgid, "SIGTERM");
    setTimeout(() => {
      for (const pgid of running) killGroup(pgid, "SIGKILL");
      process.exit(0);
    }, running.size > 0 ? 1500 : 0);
  };
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(signal, shutdown);

  checkIsolation();
  // Timers, not the request loop, keep the heartbeat and the isolation check going while a long suite runs.
  setInterval(() => {
    readLease();
    heartbeat();
  }, HEARTBEAT_MS);
  setInterval(checkIsolation, ISOLATION_CHECK_MS);
  while (!stop.signal.aborted) {
    const bound = token !== null;
    readLease();
    if (!bound && token !== null) heartbeat();
    if (token !== null) {
      let entries = [];
      try {
        entries = fs.readdirSync(mailbox);
      } catch {}
      for (const entry of entries.sort()) {
        const match = /^req-([0-9a-f]{32})$/.exec(entry);
        if (!match || processed.has(match[1])) continue;
        await processRequest(match[1]).catch((error) => log(`request ${match[1]} could not be answered: ${error.message}`));
      }
    }
    await sleep(pollMs);
  }
}

function resolveUser(name) {
  if (typeof name !== "string" || !/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/.test(name)) throw new Error("--run-as must be a user name");
  const id = (flag) => {
    const result = cp.spawnSync("/usr/bin/id", [flag, name], { encoding: "utf8", env: BASE_ENV });
    if (result.status !== 0) throw new Error(`user ${name} does not exist`);
    return Number(result.stdout.trim());
  };
  return { name, uid: id("-u"), gid: id("-g") };
}

async function main() {
  const args = process.argv.slice(2);
  const flags = {};
  for (let index = 0; index < args.length; index += 2) {
    const [flag, value] = [args[index], args[index + 1]];
    if (!["--mailbox", "--run-as", "--virtiofs-tag"].includes(flag) || value === undefined || flag in flags) {
      throw new Error("usage: nightwatch-utm-guest-agent --mailbox <path> --run-as <user> --virtiofs-tag <tag>");
    }
    flags[flag] = value;
  }
  if (Object.keys(flags).length !== 3) throw new Error("usage: nightwatch-utm-guest-agent --mailbox <path> --run-as <user> --virtiofs-tag <tag>");
  await runGuestAgent({ mailbox: flags["--mailbox"], runAs: resolveUser(flags["--run-as"]), virtiofsTag: flags["--virtiofs-tag"] });
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  main().catch((error) => {
    process.stderr.write(`nightwatch-utm-guest-agent: ${error.message}\n`);
    process.exit(1);
  });
}
