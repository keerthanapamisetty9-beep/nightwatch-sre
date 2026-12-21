#!/usr/bin/env node
/**
 * NightWatch UTM VM tool: the tart-compatible command line that runner/nightwatch-macos-runner.mjs drives
 * (`clone`, `run`, `exec -i`, `stop`, `delete`), implemented over UTM's Apple Virtualization backend. Pin this file
 * as the runner configuration's `vm.tool`. Security design: docs/runners/utm-adapter.md.
 *
 * Lifecycle goes through a pinned `utmctl`. Guest commands go through one VirtioFS shared directory (the mailbox),
 * because UTM has no stdin-capable guest channel for macOS guests; a root daemon in the guest
 * (runner/nightwatch-utm-guest-agent.mjs) executes them as an unprivileged user.
 *
 * Everything the guest writes is untrusted input: the host never writes through a directory the guest could have
 * replaced, moves response directories out of the mailbox before reading them, opens only fixed names with
 * O_NOFOLLOW, and caps every size. Only three guest command lines are accepted, and only clones of the configured
 * template whose UTM configuration has no network device and exactly one shared directory are ever booted.
 *
 * Exit codes: 0 success (for `exec`, the guest command's own exit code), 1 failure, 2 refused, 3 the guest is unsafe
 * or refused (the driver's "blocked"), 255 the guest was lost or the command ended by signal.
 */
import cp from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PROTOCOL = "nightwatch-utm-mailbox/v1";
const CONFIG_SCHEMA = "nightwatch-utm-tool-config/v1";
const SELF = fileURLToPath(import.meta.url);
const CONFIG_PATH = path.join(path.dirname(SELF), "nightwatch-utm-tool.json");
const MAILBOX_MARKER = ".nightwatch-utm-mailbox";
const GUEST_ROOT = "/private/var/tmp/nightwatch";
const AGENT_ARGV = ["/usr/bin/env", "-i", "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "node", "--input-type=module", "-"];
/** The only guest command lines the driver issues; anything else is refused here and again in the guest. */
const ALLOWED_EXEC = [["/usr/bin/true"], AGENT_ARGV, ["/usr/bin/tar", "-x", "-f", "-", "-C", `${GUEST_ROOT}/bundle`]];
/** The driver's VM names: `nwvm-pf-<24 hex>` for preflight, `nwvm-<32 hex>` for sessions. */
const VM_NAME = /^nwvm-(pf-[0-9a-f]{24}|[0-9a-f]{32})$/;
const TEMPLATE_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const HOST_ENV_PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
const MAX_CONFIG_BYTES = 16 * 1024;
const MAX_STDIN = 8 * 1024 * 1024 * 1024;
const MAX_RESULT = 64 * 1024;
const MAX_STDOUT = 64 * 1024 * 1024;
const MAX_STDERR = 1024 * 1024;
const HEARTBEAT_STALE_MS = 30_000;
const STATUS_POLL_MS = 2_000;
/** What `utmctl status` prints; anything else counts as not running. */
const STATUS_WORDS = ["stopped", "starting", "started", "pausing", "paused", "resuming", "stopping"];

const EXIT = { failed: 1, refused: 2, blocked: 3, lost: 255 };

class Refused extends Error {}
class Blocked extends Error {}
class Lost extends Error {}

// --- Configuration and pins ---------------------------------------------------------------------------------------

function currentUid() {
  return typeof process.getuid === "function" ? process.getuid() : -1;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function absolute(value, label) {
  if (typeof value !== "string" || !path.isAbsolute(value) || path.normalize(value) !== value || value.includes("\0") || value.length > 1024) {
    throw new Refused(`${label} must be a normalized absolute path`);
  }
  return value;
}

/** An operator file: regular, not a link, owned by the operator (or root when allowed), not writable by others. */
function assertOperatorFile(file, label, allowRoot) {
  const info = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!info || info.isSymbolicLink() || !info.isFile()) throw new Refused(`${label} ${file} is not a regular file`);
  if (info.uid !== currentUid() && !(allowRoot && info.uid === 0)) throw new Refused(`${label} ${file} is not owned by the operator`);
  if ((info.mode & 0o022) !== 0) throw new Refused(`${label} ${file} is writable by other users`);
  return info;
}

/** An operator-private directory: a real directory, owned by the operator, mode 0700. */
function assertPrivateDirectory(directory, label) {
  const info = fs.lstatSync(directory, { throwIfNoEntry: false });
  if (!info || info.isSymbolicLink() || !info.isDirectory() || info.uid !== currentUid() || (info.mode & 0o077) !== 0) {
    throw new Refused(`${label} ${directory} must be a private (0700) directory owned by the operator`);
  }
  return info;
}

function within(child, parent) {
  return child === parent || child.startsWith(`${parent}${path.sep}`);
}

function loadConfig() {
  const info = assertOperatorFile(CONFIG_PATH, "UTM tool configuration", false);
  if (info.size > MAX_CONFIG_BYTES) throw new Refused(`UTM tool configuration ${CONFIG_PATH} is too large`);
  let config;
  try {
    config = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
  } catch {
    throw new Refused(`UTM tool configuration ${CONFIG_PATH} is not JSON`);
  }
  const keys = ["schema", "utmctl", "utmctlSha256", "template", "documentsDirectory", "mailbox", "stateDirectory"];
  if (!isRecord(config)) throw new Refused("the UTM tool configuration must be an object");
  const extra = Object.keys(config).filter((key) => !keys.includes(key));
  const missing = keys.filter((key) => !(key in config));
  if (extra.length > 0 || missing.length > 0) throw new Refused(`the UTM tool configuration must have exactly: ${keys.join(", ")}`);
  if (config.schema !== CONFIG_SCHEMA) throw new Refused(`the UTM tool configuration schema must be ${CONFIG_SCHEMA}`);
  absolute(config.utmctl, "utmctl");
  if (typeof config.utmctlSha256 !== "string" || !/^[0-9a-f]{64}$/.test(config.utmctlSha256)) throw new Refused("utmctlSha256 must be a SHA-256 hex digest");
  if (typeof config.template !== "string" || !TEMPLATE_NAME.test(config.template) || VM_NAME.test(config.template)) throw new Refused("template must be a plain VM name that is not a NightWatch session name");
  for (const key of ["documentsDirectory", "mailbox", "stateDirectory"]) absolute(config[key], key);
  const { documentsDirectory, mailbox, stateDirectory } = config;
  if (within(mailbox, stateDirectory) || within(stateDirectory, mailbox) || within(mailbox, documentsDirectory) || within(stateDirectory, documentsDirectory)) {
    throw new Refused("mailbox, stateDirectory, and documentsDirectory must not contain one another");
  }
  if (within(path.dirname(CONFIG_PATH), mailbox)) throw new Refused("the UTM tool must not live inside its mailbox");
  const mailboxInfo = assertPrivateDirectory(mailbox, "mailbox");
  const stateInfo = assertPrivateDirectory(stateDirectory, "stateDirectory");
  if (mailboxInfo.dev !== stateInfo.dev) throw new Refused("mailbox and stateDirectory must be on the same volume");
  const marker = fs.lstatSync(path.join(mailbox, MAILBOX_MARKER), { throwIfNoEntry: false });
  if (!marker || !marker.isFile()) throw new Refused(`mailbox ${mailbox} is not marked as a dedicated NightWatch mailbox (${MAILBOX_MARKER})`);
  return config;
}

function ensureStateDirectories(config) {
  for (const name of ["inbox", "outbox"]) {
    const directory = path.join(config.stateDirectory, name);
    try {
      fs.mkdirSync(directory, { mode: 0o700 });
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    assertPrivateDirectory(directory, "state directory");
  }
}

function hashFile(file) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const buffer = Buffer.alloc(1024 * 1024);
    for (let read; (read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0; ) hash.update(buffer.subarray(0, read));
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function assertUtmctl(config) {
  assertOperatorFile(config.utmctl, "utmctl", true);
  if (hashFile(config.utmctl) !== config.utmctlSha256) throw new Refused(`utmctl ${config.utmctl} does not match its pinned SHA-256`);
}

// --- utmctl -------------------------------------------------------------------------------------------------------

function runProcess(file, args, timeoutMs) {
  return new Promise((done) => {
    const child = cp.spawn(file, args, { env: { PATH: HOST_ENV_PATH, HOME: process.env.HOME ?? "/", LANG: "C", LC_ALL: "C" }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (chunk) => (stdout = `${stdout}${chunk}`.slice(-65536)));
    child.stderr.on("data", (chunk) => (stderr = `${stderr}${chunk}`.slice(-4096)));
    child.on("error", (error) => {
      clearTimeout(timer);
      done({ code: null, stdout: "", stderr: error.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      done({ code, stdout, stderr });
    });
  });
}

async function utmctl(config, args, timeoutMs = 120_000) {
  assertUtmctl(config);
  return runProcess(config.utmctl, args, timeoutMs);
}

/** `missing`, one of {@link STATUS_WORDS}, or `unknown`. */
async function vmStatus(config, name) {
  const result = await utmctl(config, ["status", name], 60_000);
  const said = `${result.stdout}\n${result.stderr}`;
  if (result.code !== 0) return /not found/i.test(said) ? "missing" : "unknown";
  const word = result.stdout.trim().toLowerCase();
  return STATUS_WORDS.includes(word) ? word : "unknown";
}

async function waitForStatus(config, name, accepted, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const status = await vmStatus(config, name);
    if (accepted.includes(status)) return status;
    if (Date.now() > deadline) return status;
    await sleep(500);
  }
}

const sleep = (ms) => new Promise((wake) => setTimeout(wake, ms));

// --- UTM configuration checks -------------------------------------------------------------------------------------

function unescapeXml(text) {
  return text.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (_, entity) => {
    const named = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" }[entity];
    if (named) return named;
    return String.fromCodePoint(entity[1] === "x" ? Number.parseInt(entity.slice(2), 16) : Number.parseInt(entity.slice(1), 10));
  });
}

/** A minimal XML property-list parser: dict, array, key, string, integer, real, true, false, data, date. */
export function parsePlist(xml) {
  const tokens = xml.replace(/<\?xml[^>]*\?>|<!DOCTYPE[^>]*>|<!--[\s\S]*?-->/g, "").match(/<[^>]+>|[^<]+/g) ?? [];
  let index = 0;
  const next = () => {
    while (index < tokens.length && !tokens[index].startsWith("<") && tokens[index].trim() === "") index += 1;
    return tokens[index++];
  };
  const textUntil = (close) => {
    let text = "";
    while (index < tokens.length && tokens[index] !== close) text += tokens[index++];
    if (tokens[index++] !== close) throw new Error(`malformed property list: missing ${close}`);
    return unescapeXml(text);
  };
  const value = (open) => {
    switch (open) {
      case "<dict/>":
        return {};
      case "<array/>":
        return [];
      case "<string/>":
        return "";
      case "<true/>":
        return true;
      case "<false/>":
        return false;
      case "<string>":
        return textUntil("</string>");
      case "<integer>":
        return Number.parseInt(textUntil("</integer>"), 10);
      case "<real>":
        return Number.parseFloat(textUntil("</real>"));
      case "<date>":
        return { date: textUntil("</date>") };
      case "<data>":
        return { data: textUntil("</data>").replace(/\s+/g, "") };
      case "<array>": {
        const items = [];
        for (let token = next(); token !== "</array>"; token = next()) {
          if (token === undefined) throw new Error("malformed property list: unterminated array");
          items.push(value(token));
        }
        return items;
      }
      case "<dict>": {
        const record = {};
        for (let token = next(); token !== "</dict>"; token = next()) {
          if (token !== "<key>") throw new Error("malformed property list: expected a key");
          const key = textUntil("</key>");
          if (Object.hasOwn(record, key)) throw new Error(`malformed property list: duplicate key ${key}`);
          record[key] = value(next());
        }
        return record;
      }
      default:
        throw new Error(`malformed property list: unexpected ${String(open).slice(0, 40)}`);
    }
  };
  if (next() !== '<plist version="1.0">') throw new Error("not a version 1.0 property list");
  const root = value(next());
  if (next() !== "</plist>") throw new Error("malformed property list: trailing content");
  return root;
}

async function readUtmConfig(file) {
  const info = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!info || info.isSymbolicLink() || !info.isFile()) throw new Blocked(`UTM configuration ${file} is missing or not a regular file`);
  const converted = await runProcess("/usr/bin/plutil", ["-convert", "xml1", "-o", "-", "--", file], 30_000);
  if (converted.code !== 0) throw new Blocked(`UTM configuration ${file} could not be read: ${converted.stderr.trim()}`);
  try {
    return parsePlist(converted.stdout);
  } catch (error) {
    throw new Blocked(`UTM configuration ${file}: ${error.message}`);
  }
}

const TOP_LEVEL_KEYS = ["Backend", "ConfigurationVersion", "Display", "Drive", "Information", "Network", "Serial", "SharedDirectory", "System", "Virtualization"];
const VIRTUALIZATION_KEYS = ["Audio", "AudioInput", "Balloon", "ClipboardSharing", "Entropy", "Keyboard", "Pointer", "Rosetta"];

/** Everything that makes a UTM VM unfit to run candidate code; empty means fit. */
export function hardeningProblems(config, hostArch = process.arch) {
  const problems = [];
  if (!isRecord(config)) return ["the configuration is not a dictionary"];
  const unknown = Object.keys(config).filter((key) => !TOP_LEVEL_KEYS.includes(key));
  if (unknown.length > 0) problems.push(`unreviewed configuration keys: ${unknown.join(", ")}`);
  if (config.Backend !== "Apple") problems.push(`backend is ${String(config.Backend)}, not Apple Virtualization`);
  if (config.ConfigurationVersion !== 4) problems.push(`configuration version ${String(config.ConfigurationVersion)} is not the reviewed version 4`);
  const system = isRecord(config.System) ? config.System : {};
  const arch = { arm64: "aarch64", x64: "x86_64" }[hostArch];
  if (system.Architecture !== arch) problems.push(`architecture ${String(system.Architecture)} is not this Mac's ${String(arch)}`);
  if (!isRecord(system.Boot) || system.Boot.OperatingSystem !== "macOS") problems.push("the guest is not macOS");
  if (!Array.isArray(config.Network) || config.Network.length !== 0) problems.push(`the VM has ${Array.isArray(config.Network) ? config.Network.length : "unknown"} network device(s); it must have none`);
  if (config.Serial !== undefined && (!Array.isArray(config.Serial) || config.Serial.length !== 0)) problems.push("the VM has serial ports");
  const shares = config.SharedDirectory;
  if (!Array.isArray(shares) || shares.length !== 1) {
    problems.push(`the VM has ${Array.isArray(shares) ? shares.length : "no"} shared directories; it must have exactly one (the mailbox)`);
  } else {
    const share = shares[0];
    if (!isRecord(share) || !isRecord(share.Bookmark) || typeof share.Bookmark.data !== "string" || Object.keys(share).some((key) => key !== "Bookmark" && key !== "ReadOnly")) {
      problems.push("the shared directory entry is not a plain bookmark");
    } else if (share.ReadOnly !== false) {
      problems.push("the mailbox share must be read-write");
    }
  }
  const drives = config.Drive;
  if (!Array.isArray(drives) || drives.length !== 1) {
    problems.push(`the VM has ${Array.isArray(drives) ? drives.length : "no"} drives; it must have exactly one`);
  } else {
    const drive = drives[0];
    if (
      !isRecord(drive) ||
      Object.keys(drive).some((key) => !["Identifier", "ImageName", "Nvme", "ReadOnly"].includes(key)) ||
      typeof drive.ImageName !== "string" ||
      drive.ImageName.includes("/") ||
      drive.ImageName.startsWith(".")
    ) {
      problems.push("the drive is not a plain disk image inside the VM bundle");
    }
  }
  const virtualization = isRecord(config.Virtualization) ? config.Virtualization : {};
  const unknownDevices = Object.keys(virtualization).filter((key) => !VIRTUALIZATION_KEYS.includes(key));
  if (unknownDevices.length > 0) problems.push(`unreviewed virtualization settings: ${unknownDevices.join(", ")}`);
  for (const key of ["Audio", "AudioInput", "ClipboardSharing"]) if (virtualization[key] !== false) problems.push(`${key} must be off`);
  if (virtualization.Rosetta !== undefined && virtualization.Rosetta !== false) problems.push("Rosetta must be off");
  return problems;
}

function bundleConfigPath(config, name) {
  return path.join(config.documentsDirectory, `${name}.utm`, "config.plist");
}

async function hardenedConfig(config, name) {
  const parsed = await readUtmConfig(bundleConfigPath(config, name));
  const problems = hardeningProblems(parsed);
  if (problems.length > 0) throw new Blocked(`UTM VM ${name} is not hardened: ${problems.join("; ")}`);
  return parsed;
}

/** A clone must share exactly the template's mailbox. */
async function verifiedClone(config, name) {
  const template = await hardenedConfig(config, config.template);
  const clone = await hardenedConfig(config, name);
  if (JSON.stringify(clone.SharedDirectory) !== JSON.stringify(template.SharedDirectory)) throw new Blocked(`UTM VM ${name} does not share the template's mailbox`);
  return clone;
}

// --- Lease (host-private): one NightWatch VM at a time ------------------------------------------------------------

const leasePath = (config) => path.join(config.stateDirectory, "lease.json");

function readLease(config) {
  const body = readPrivateFile(leasePath(config), MAX_RESULT);
  if (body === null) return null;
  try {
    const lease = JSON.parse(body.toString("utf8"));
    return isRecord(lease) && typeof lease.vmName === "string" ? lease : null;
  } catch {
    return null;
  }
}

function writeLease(config, lease, create) {
  if (create) {
    fs.writeFileSync(leasePath(config), JSON.stringify(lease), { flag: "wx", mode: 0o600 });
    return;
  }
  const temporary = `${leasePath(config)}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, JSON.stringify(lease), { flag: "wx", mode: 0o600 });
  fs.renameSync(temporary, leasePath(config));
}

function releaseLease(config, name) {
  const lease = readLease(config);
  if (lease?.vmName === name) fs.rmSync(leasePath(config), { force: true });
}

// --- Mailbox ------------------------------------------------------------------------------------------------------

/**
 * Reads a file the guest may have written: no symlinks, no FIFOs or devices (O_NONBLOCK keeps a FIFO from blocking),
 * capped. Returns the body and the host-side modification time, or null when absent.
 */
function readUntrusted(file, max) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new Lost(`refusing to read ${path.basename(file)} from the mailbox: ${error.code === "ELOOP" ? "it is a symbolic link" : error.code}`);
  }
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile()) throw new Lost(`refusing to read ${path.basename(file)} from the mailbox: not a regular file`);
    if (info.size > max) throw new Lost(`${path.basename(file)} in the mailbox exceeds ${max} bytes`);
    const chunks = [];
    let total = 0;
    const buffer = Buffer.alloc(Math.min(Math.max(info.size, 1), 1024 * 1024) + 1);
    for (let read; (read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0; ) {
      total += read;
      if (total > max) throw new Lost(`${path.basename(file)} in the mailbox exceeds ${max} bytes`);
      chunks.push(Buffer.from(buffer.subarray(0, read)));
    }
    return { body: Buffer.concat(chunks), mtimeMs: info.mtimeMs };
  } finally {
    fs.closeSync(fd);
  }
}

function readPrivateFile(file, max) {
  const read = readUntrusted(file, max);
  return read === null ? null : read.body;
}

/** Empties the mailbox (except the operator's marker). `rm` removes links themselves, never their targets. */
function resetMailbox(config) {
  for (const entry of fs.readdirSync(config.mailbox)) {
    if (entry === MAILBOX_MARKER) continue;
    fs.rmSync(path.join(config.mailbox, entry), { recursive: true, force: true });
  }
}

/** Writes a file into the mailbox root atomically: built in host-private state, then renamed over the target name. */
function placeInMailbox(config, name, body) {
  const temporary = path.join(config.stateDirectory, "outbox", `${name}.${crypto.randomBytes(8).toString("hex")}`);
  fs.writeFileSync(temporary, body, { flag: "wx", mode: 0o600 });
  fs.renameSync(temporary, path.join(config.mailbox, name));
}

function exact(record, keys, label) {
  if (!isRecord(record)) throw new Lost(`${label} is not an object`);
  const extra = Object.keys(record).filter((key) => !keys.includes(key));
  const missing = keys.filter((key) => !(key in record));
  if (extra.length > 0 || missing.length > 0) throw new Lost(`${label} does not have exactly: ${keys.join(", ")}`);
  return record;
}

/** The current guest's heartbeat, bound to this boot's token; null when absent or stale. */
function readHello(config, token) {
  const read = readUntrusted(path.join(config.mailbox, "hello.json"), MAX_RESULT);
  if (read === null) return null;
  if (Date.now() - read.mtimeMs > HEARTBEAT_STALE_MS) return null;
  let hello;
  try {
    hello = exact(JSON.parse(read.body.toString("utf8")), ["protocol", "token", "bootId", "pid", "isolation"], "the guest heartbeat");
  } catch {
    return null;
  }
  if (hello.protocol !== PROTOCOL || hello.token !== token || typeof hello.bootId !== "string" || !/^[0-9a-f]{32}$/.test(hello.bootId)) return null;
  const isolation = isRecord(hello.isolation) ? hello.isolation : {};
  return { bootId: hello.bootId, isolationOk: isolation.ok === true, problems: Array.isArray(isolation.problems) ? isolation.problems.map(String).slice(0, 10) : [] };
}

// --- Commands -----------------------------------------------------------------------------------------------------

function vmName(value) {
  if (typeof value !== "string" || !VM_NAME.test(value)) throw new Refused(`${String(value)} is not a NightWatch VM name`);
  return value;
}

function expectArgs(args, count, usage) {
  if (args.length !== count) throw new Refused(`usage: ${usage}`);
}

async function cloneCommand(config, args) {
  expectArgs(args, 2, "clone <template> <name>");
  const [image, name] = args;
  if (image !== config.template) throw new Refused(`only the configured template ${config.template} may be cloned`);
  vmName(name);
  const templateStatus = await vmStatus(config, config.template);
  if (templateStatus !== "stopped") throw new Blocked(`template ${config.template} must be stopped (it is ${templateStatus}); booting it would change its pinned image`);
  await hardenedConfig(config, config.template);
  if ((await vmStatus(config, name)) !== "missing") throw new Refused(`VM ${name} already exists`);
  const lease = { vmName: name, token: null, at: new Date().toISOString() };
  try {
    writeLease(config, lease, true);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    const held = readLease(config);
    if (held && (await vmStatus(config, held.vmName)) !== "missing") throw new Refused(`another NightWatch VM (${held.vmName}) exists; only one may run at a time`);
    writeLease(config, lease, false);
  }
  const cloned = await utmctl(config, ["clone", config.template, "--name", name], 600_000);
  if (cloned.code !== 0) {
    releaseLease(config, name);
    throw new Error(`utmctl could not clone ${config.template}: ${cloned.stderr.trim() || `exit ${String(cloned.code)}`}`);
  }
  try {
    await verifiedClone(config, name);
  } catch (error) {
    const removed = await utmctl(config, ["delete", name]);
    if (removed.code === 0) releaseLease(config, name);
    throw new Blocked(`${error.message}${removed.code === 0 ? "" : `; and the clone could not be deleted: ${removed.stderr.trim()}`}`);
  }
}

async function runCommand(config, args) {
  if (args.length !== 3 || args[1] !== "--no-graphics" || args[2] !== "--net-softnet") throw new Refused("usage: run <name> --no-graphics --net-softnet (no other options, never --dir)");
  const name = vmName(args[0]);
  const lease = readLease(config);
  if (lease?.vmName !== name) throw new Refused(`VM ${name} was not cloned by this tool`);
  const status = await vmStatus(config, name);
  if (status !== "stopped") throw new Refused(`VM ${name} is ${status}, not stopped`);
  await verifiedClone(config, name);
  const token = crypto.randomBytes(16).toString("hex");
  writeLease(config, { ...lease, token }, false);
  resetMailbox(config);
  placeInMailbox(config, "lease.json", JSON.stringify({ protocol: PROTOCOL, token, vmName: name }));
  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    await utmctl(config, ["stop", name, "--force"], 120_000).catch(() => undefined);
    process.exit(143);
  };
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(signal, () => void stop());
  const started = await utmctl(config, ["start", name, "--hide"], 180_000);
  if (started.code !== 0) throw new Error(`utmctl could not start ${name}: ${started.stderr.trim() || `exit ${String(started.code)}`}`);
  // Like tart's `run`, this lasts as long as the VM.
  for (;;) {
    await sleep(STATUS_POLL_MS);
    const now = await vmStatus(config, name);
    if (now === "stopped" || now === "missing") return;
  }
}

async function stopCommand(config, args) {
  expectArgs(args, 1, "stop <name>");
  const name = vmName(args[0]);
  const status = await vmStatus(config, name);
  if (status === "missing") throw new Error(`VM ${name} does not exist`);
  if (status === "stopped") return;
  await utmctl(config, ["stop", name, "--force"], 120_000);
  if ((await waitForStatus(config, name, ["stopped", "missing"], 60_000)) !== "stopped") {
    await utmctl(config, ["stop", name, "--kill"], 60_000);
    const final = await waitForStatus(config, name, ["stopped", "missing"], 30_000);
    if (final !== "stopped" && final !== "missing") throw new Error(`VM ${name} did not stop (it is ${final})`);
  }
}

async function deleteCommand(config, args) {
  expectArgs(args, 1, "delete <name>");
  const name = vmName(args[0]);
  const status = await vmStatus(config, name);
  if (status === "missing") {
    releaseLease(config, name);
    throw new Error(`VM ${name} does not exist`);
  }
  if (status !== "stopped") throw new Error(`VM ${name} is ${status}; stop it before deleting`);
  // Only a clone of the template (same mailbox share) is ever deleted.
  await verifiedClone(config, name);
  const deleted = await utmctl(config, ["delete", name], 120_000);
  if (deleted.code !== 0) throw new Error(`utmctl could not delete ${name}: ${deleted.stderr.trim() || `exit ${String(deleted.code)}`}`);
  const after = await vmStatus(config, name);
  if (after !== "missing") throw new Error(`VM ${name} still exists after delete (it is ${after})`);
  if (readLease(config)?.vmName === name) {
    resetMailbox(config);
    releaseLease(config, name);
  }
}

/** Copies this process's stdin into a host-private file, hashing it; refuses more than {@link MAX_STDIN} bytes. */
async function spoolStdin(file) {
  const hash = crypto.createHash("sha256");
  const out = fs.createWriteStream(file, { flags: "wx", mode: 0o600 });
  let bytes = 0;
  try {
    for await (const chunk of process.stdin) {
      bytes += chunk.length;
      if (bytes > MAX_STDIN) throw new Refused(`stdin exceeds ${MAX_STDIN} bytes`);
      hash.update(chunk);
      if (!out.write(chunk)) await new Promise((drain) => out.once("drain", drain));
    }
  } finally {
    await new Promise((closed) => out.end(closed));
  }
  return { bytes, sha256: hash.digest("hex") };
}

const RESULT_KEYS = ["protocol", "id", "bootId", "status", "exitCode", "signal", "stdoutBytes", "stdoutSha256", "stderrBytes", "stderrSha256", "cleanup", "reason"];

/** Moves a guest response out of the mailbox, then reads and checks it where the guest can no longer change it. */
function collectResponse(config, id, bootId) {
  const inbox = path.join(config.stateDirectory, "inbox", id);
  fs.renameSync(path.join(config.mailbox, `res-${id}`), inbox);
  try {
    const info = fs.lstatSync(inbox);
    if (info.isSymbolicLink() || !info.isDirectory()) throw new Lost("the guest's response is not a directory");
    const read = (name, max) => readUntrusted(path.join(inbox, name), max)?.body ?? null;
    const raw = read("result.json", MAX_RESULT);
    if (raw === null) throw new Lost("the guest's response has no result");
    let result;
    try {
      result = JSON.parse(raw.toString("utf8"));
    } catch {
      throw new Lost("the guest's result is not JSON");
    }
    exact(result, RESULT_KEYS, "the guest's result");
    if (result.protocol !== PROTOCOL || result.id !== id) throw new Lost("the guest's result is for another request");
    if (result.bootId !== bootId) throw new Lost("the guest's result is from another boot");
    const stdout = read("stdout", MAX_STDOUT) ?? Buffer.alloc(0);
    const stderr = read("stderr", MAX_STDERR) ?? Buffer.alloc(0);
    if (stdout.length !== result.stdoutBytes || sha256(stdout) !== result.stdoutSha256) throw new Lost("the guest's stdout does not match its result");
    if (stderr.length !== result.stderrBytes || sha256(stderr) !== result.stderrSha256) throw new Lost("the guest's stderr does not match its result");
    return { result, stdout, stderr };
  } finally {
    fs.rmSync(inbox, { recursive: true, force: true });
  }
}

async function execCommand(config, args) {
  if (args[0] !== "-i" || args.length < 3) throw new Refused("usage: exec -i <name> <command...>");
  const name = vmName(args[1]);
  const argv = args.slice(2);
  if (!ALLOWED_EXEC.some((allowed) => allowed.length === argv.length && allowed.every((part, index) => part === argv[index]))) {
    throw new Refused("only the runner driver's fixed guest commands may be executed");
  }
  const lease = readLease(config);
  if (lease?.vmName !== name || typeof lease.token !== "string") throw new Error(`VM ${name} is not running`);
  const status = await vmStatus(config, name);
  if (status !== "started") throw new Error(`VM ${name} is not running (${status})`);
  const hello = readHello(config, lease.token);
  if (hello === null) throw new Error(`the guest agent of ${name} is not ready`);
  if (!hello.isolationOk) throw new Blocked(`the guest agent of ${name} reports an unsafe guest: ${hello.problems.join("; ") || "unspecified"}`);

  const id = crypto.randomBytes(16).toString("hex");
  const outgoing = path.join(config.stateDirectory, "outbox", `req-${id}`);
  fs.mkdirSync(outgoing, { mode: 0o700 });
  let placed = false;
  const cleanup = () => {
    fs.rmSync(outgoing, { recursive: true, force: true });
    for (const entry of [`req-${id}`, `cancel-${id}`, `res-${id}`]) fs.rmSync(path.join(config.mailbox, entry), { recursive: true, force: true });
  };
  const onSignal = () => {
    if (placed) {
      try {
        placeInMailbox(config, `cancel-${id}`, "");
      } catch {}
    }
    process.exit(143);
  };
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(signal, onSignal);
  try {
    const stdin = await spoolStdin(path.join(outgoing, "stdin"));
    fs.writeFileSync(path.join(outgoing, "request.json"), JSON.stringify({ protocol: PROTOCOL, id, argv, stdinBytes: stdin.bytes, stdinSha256: stdin.sha256 }), { flag: "wx", mode: 0o600 });
    fs.renameSync(outgoing, path.join(config.mailbox, `req-${id}`));
    placed = true;

    let lastCheck = Date.now();
    for (;;) {
      if (fs.lstatSync(path.join(config.mailbox, `res-${id}`), { throwIfNoEntry: false })) break;
      if (Date.now() - lastCheck >= STATUS_POLL_MS) {
        lastCheck = Date.now();
        const current = readHello(config, lease.token);
        if (current === null || current.bootId !== hello.bootId) throw new Lost(`the guest agent of ${name} stopped answering`);
        if ((await vmStatus(config, name)) !== "started") throw new Lost(`VM ${name} stopped while running a command`);
      }
      await sleep(100);
    }
    const { result, stdout, stderr } = collectResponse(config, id, hello.bootId);
    if (result.status === "refused") throw new Blocked(`the guest agent refused the command: ${String(result.reason).slice(0, 500)}`);
    process.stderr.write(stderr);
    if (result.cleanup !== "clean") throw new Lost(`processes of the guest's runner user survived the command: ${String(result.reason ?? "").slice(0, 500)}`);
    await new Promise((written) => process.stdout.write(stdout, written));
    if (result.status === "exited" && Number.isInteger(result.exitCode) && result.exitCode >= 0 && result.exitCode <= 255) return result.exitCode;
    throw new Lost(`the guest command ended ${result.status}${result.signal ? ` (${result.signal})` : ""}`);
  } finally {
    for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.off(signal, onSignal);
    cleanup();
  }
}

const COMMANDS = { clone: cloneCommand, run: runCommand, exec: execCommand, stop: stopCommand, delete: deleteCommand };

function exitCodeFor(error) {
  if (error instanceof Refused) return EXIT.refused;
  if (error instanceof Blocked) return EXIT.blocked;
  if (error instanceof Lost) return EXIT.lost;
  return EXIT.failed;
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  try {
    if (!Object.hasOwn(COMMANDS, command)) throw new Refused(`usage: nightwatch-utm-tool <${Object.keys(COMMANDS).join("|")}> ...`);
    const config = loadConfig();
    ensureStateDirectories(config);
    assertUtmctl(config);
    const code = await COMMANDS[command](config, args);
    process.exitCode = typeof code === "number" ? code : 0;
  } catch (error) {
    process.stderr.write(`nightwatch-utm-tool: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = exitCodeFor(error);
  }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(SELF)) await main();
