import { createHash, randomBytes } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { RUNNER_CONFIG_SCHEMA, vmImageDigest, type PinnedImageFile, type TrustedRunnerConfig } from "./isolated-runner.js";
import { shortTempRoot } from "./validation-environment.js";

/**
 * TEST DOUBLE ONLY. A fake, tart-shaped VM tool for exercising the real macOS runner driver offline. Its "VMs" are
 * directories and every "guest" command runs on this Mac; a preload only *simulates* a VM's network, filesystem,
 * and nested-Seatbelt isolation for the driver's guest agent (it never makes external connections). It isolates
 * nothing, so it is only ever used through injected (never trusted) drivers: results through it are simulated.
 */

export const DRIVER_PATH = resolve("runner", "nightwatch-macos-runner.mjs");
export const DRIVER_ID = "nightwatch-macos-vm";
export const DRIVER_VERSION = "1.0.0";
export const FAKE_IMAGE = "nightwatch-fake-image";
const GUEST_ROOT = "/private/var/nightwatch";

export interface FakeGuestSettings {
  /**
   * How the image left the driver's private tree before boot. `private` (the tart template default): empty, 0700,
   * this user's. `missing` (the UTM default, where the guest agent creates it). The rest are unsafe: `shared`
   * (mode 0777), `symlink` (a link to a private directory), `dirty` (holds a file), `writable-parent` (its parent
   * is writable by anyone and not sticky), `acl-root`/`acl-parent` (mode bits look private, but a macOS ACL lets
   * everyone add and delete entries). `acl-deny` is safe: its only ACL entries take rights away.
   */
  readonly rootState?: "private" | "missing" | "shared" | "symlink" | "dirty" | "writable-parent" | "acl-root" | "acl-parent" | "acl-deny";
  /** Points the agent at a program (`tool`) or a PATH directory (`path`) that a non-root user can rewrite. */
  readonly untrusted?: "tool" | "path";
  /** `open`: external connections "succeed" (simulated, no real traffic). */
  readonly network?: "blocked" | "open";
  /** `shared`: loopback connections really reach host listeners, as in a VM that shares the host's network. */
  readonly loopback?: "private" | "shared";
  /** `exposed`: host paths are really readable, as with a host mount. */
  readonly hostFiles?: "hidden" | "exposed";
  readonly nestedSeatbelt?: boolean;
  /** Reports a suite's process group as still alive after it was killed, as a process that escaped the kill would. */
  readonly survivors?: boolean;
}

export interface FakeVmSettings {
  readonly bootFails?: boolean;
  /** The VM takes this long to answer after `run`, leaving time to interrupt a boot. */
  readonly bootDelayMs?: number;
  /** `delete` fails and the VM stays, as with a wedged VM tool. */
  readonly deleteFails?: boolean;
  /** `delete` claims success but the VM keeps answering. */
  readonly deleteLies?: boolean;
  /** Ends the Nth (1-based) guest-agent call of this command with no answer, as a crashed VM would. */
  readonly crash?: { readonly command: string; readonly at: number };
  /** Changes the guest copy right after the bundle is extracted, as corruption in transit would. */
  readonly tamper?: "workspace" | "dependencies" | "missing-objects";
  readonly guest?: FakeGuestSettings;
}

/**
 * Shared by both fake VMs (needs `fs` and `path`): lays out a guest directory as an image would have left it, and maps
 * the guest paths in the agent's command line and source onto it.
 */
export const FAKE_GUEST_SOURCE = `
import { spawnSync as fakeGuestSpawnSync } from "node:child_process";
const GUEST_ROOT = ${JSON.stringify(GUEST_ROOT)};
function addAcl(target, entry) {
  const result = fakeGuestSpawnSync("/bin/chmod", ["+a", entry, target], { encoding: "utf8" });
  if (result.status !== 0) throw new Error("chmod +a failed: " + result.stderr);
}
function arrangeGuest(guestDir, settings, provided) {
  const guestRoot = path.join(guestDir, "nightwatch");
  fs.mkdirSync(guestDir, { recursive: true });
  const state = settings.rootState || (provided ? "private" : "missing");
  if (["private", "dirty", "writable-parent", "acl-root"].includes(state) || (provided && ["acl-parent", "acl-deny"].includes(state))) fs.mkdirSync(guestRoot, { mode: 0o700 });
  if (state === "dirty") fs.writeFileSync(path.join(guestRoot, "left-over"), "planted before boot");
  if (state === "writable-parent") fs.chmodSync(guestDir, 0o777);
  if (state === "acl-root") addAcl(guestRoot, "everyone allow add_file,add_subdirectory,delete_child");
  if (state === "acl-parent") addAcl(guestDir, "everyone allow add_file,add_subdirectory,delete_child");
  if (state === "acl-deny") {
    addAcl(guestDir, "everyone deny chown");
    if (provided) addAcl(guestRoot, "everyone deny chown");
  }
  if (state === "shared") {
    fs.mkdirSync(guestRoot);
    fs.chmodSync(guestRoot, 0o777);
  }
  if (state === "symlink") {
    fs.mkdirSync(path.join(guestDir, "elsewhere"), { mode: 0o700 });
    fs.symlinkSync(path.join(guestDir, "elsewhere"), guestRoot);
  }
  if (settings.untrusted) {
    const planted = path.join(guestDir, "planted");
    fs.mkdirSync(planted);
    fs.chmodSync(planted, 0o777);
    fs.writeFileSync(path.join(planted, "npm"), "#!/bin/sh\\necho planted\\n", { mode: 0o755 });
  }
  return guestRoot;
}
const mapGuestPath = (text, guestDir) => text.split(GUEST_ROOT).join(path.join(guestDir, "nightwatch"));
function mapAgentText(text, guestDir, settings) {
  const planted = path.join(guestDir, "planted");
  let mapped = mapGuestPath(text, guestDir);
  if (settings.untrusted === "tool") mapped = mapped.split('"/usr/local/bin/npm"').join(JSON.stringify(path.join(planted, "npm")));
  if (settings.untrusted === "path") mapped = mapped.split('const GUEST_PATH = "').join('const GUEST_PATH = "' + planted + ":");
  return mapped;
}
`;

const TOOL_SOURCE = (node: string) => `#!${node}
// TEST DOUBLE ONLY: fake tart-shaped VM tool. VMs are directories; guest commands run on this Mac.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.dirname(fileURLToPath(import.meta.url));
const settings = JSON.parse(fs.readFileSync(path.join(root, "fake-vm.json"), "utf8"));
${FAKE_GUEST_SOURCE}
const [command, ...args] = process.argv.slice(2);
fs.appendFileSync(path.join(root, "calls.log"), JSON.stringify({ command, args: args.map((arg) => arg.slice(0, 120)) }) + "\\n");
const vmDir = (name) => path.join(root, "vms", name);
const fail = (message) => { process.stderr.write(message + "\\n"); process.exit(1); };
if (command === "clone") {
  const [image, name] = args;
  if (!settings.images.includes(image)) fail("image " + image + " not found");
  if (fs.existsSync(vmDir(name))) fail("VM " + name + " already exists");
  arrangeGuest(path.join(vmDir(name), "guest"), settings.guest || {}, true);
} else if (command === "run") {
  const [name] = args;
  if (!fs.existsSync(vmDir(name))) fail("VM " + name + " does not exist");
  if (settings.bootFails) fail("boot failed (simulated)");
  const running = path.join(vmDir(name), "running");
  setTimeout(() => {
    if (!fs.existsSync(vmDir(name))) process.exit(1);
    fs.writeFileSync(running, String(args.slice(1)));
    // Like a real VM tool, \`run\` lasts as long as the VM: until \`stop\`/\`delete\`, or 10 minutes at most.
    const started = Date.now();
    const timer = setInterval(() => {
      if (!fs.existsSync(running) || Date.now() - started > 600000) {
        clearInterval(timer);
        fs.rmSync(running, { force: true });
      }
    }, 100);
  }, settings.bootDelayMs || 0);
} else if (command === "stop") {
  fs.rmSync(path.join(vmDir(args[0]), "running"), { force: true });
} else if (command === "delete") {
  if (!fs.existsSync(vmDir(args[0]))) fail("VM " + args[0] + " does not exist");
  if (settings.deleteFails) fail("delete failed (simulated)");
  if (settings.deleteLies) {
    fs.writeFileSync(path.join(vmDir(args[0]), "running"), "still here");
    process.exit(0);
  }
  fs.rmSync(vmDir(args[0]), { recursive: true, force: true });
} else if (command === "exec") {
  if (args[0] !== "-i") fail("exec needs -i");
  const name = args[1];
  if (!fs.existsSync(path.join(vmDir(name), "running"))) fail("VM " + name + " is not running");
  const guestDir = path.join(vmDir(name), "guest");
  const guest = path.join(guestDir, "nightwatch");
  const argv = args.slice(2).map((arg) => mapGuestPath(arg, guestDir));
  const chunks = [];
  process.stdin.on("data", (chunk) => chunks.push(chunk));
  process.stdin.on("end", () => {
    let input = Buffer.concat(chunks);
    const agentCommand = argv.includes("--input-type=module") ? (/await agentMain\\("(\\w+)"/.exec(input.toString("utf8")) || [])[1] || "unknown" : null;
    if (agentCommand) {
      const counter = path.join(vmDir(name), "count-" + agentCommand);
      const count = Number(fs.existsSync(counter) ? fs.readFileSync(counter, "utf8") : "0") + 1;
      fs.writeFileSync(counter, String(count));
      if (settings.crash && settings.crash.command === agentCommand && settings.crash.at === count) process.exit(255);
      argv.splice(2, 0, "NODE_OPTIONS=--require=" + path.join(root, "preload.cjs"), "FAKE_VM=" + JSON.stringify({ ...(settings.guest || {}), guestRoot: guest }));
      input = Buffer.from(mapAgentText(input.toString("utf8"), guestDir, settings.guest || {}));
    }
    const child = spawn(argv[0], argv.slice(1), { stdio: ["pipe", "inherit", "inherit"] });
    for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(signal, () => child.kill(signal));
    child.stdin.on("error", () => undefined);
    child.stdin.end(input);
    child.on("close", (code, signal) => {
      if (argv[0] === "/usr/bin/tar" && code === 0 && settings.tamper) {
        const workspace = path.join(guest, "bundle", "workspace");
        if (settings.tamper === "workspace") fs.appendFileSync(path.join(workspace, "README.md"), "tampered in transit\\n");
        if (settings.tamper === "dependencies") fs.appendFileSync(path.join(workspace, "node_modules", "left-pad", "index.js"), "// tampered\\n");
        if (settings.tamper === "missing-objects") {
          const pack = path.join(workspace, ".git", "objects", "pack");
          for (const entry of fs.readdirSync(pack)) fs.rmSync(path.join(pack, entry));
        }
      }
      process.exit(code === null ? 255 : code);
    });
  });
} else {
  fail("unknown command " + command);
}
`;

export const PRELOAD_SOURCE = `// TEST DOUBLE ONLY: simulates a VM's isolation for the guest agent running on this Mac. Never real isolation.
const net = require("node:net");
const fs = require("node:fs");
const cp = require("node:child_process");
const path = require("node:path");
const settings = JSON.parse(process.env.FAKE_VM || "{}");
const own = new Set();
const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
  this.once("listening", () => { const address = this.address(); if (address && typeof address === "object") own.add(address.port); });
  return listen.apply(this, args);
};
const realConnect = net.connect;
const failed = (code) => { const socket = new net.Socket(); process.nextTick(() => socket.destroy(Object.assign(new Error(code + " (simulated VM network)"), { code }))); return socket; };
const reached = () => { const socket = new net.Socket(); process.nextTick(() => socket.emit("connect")); return socket; };
function connect(...args) {
  const options = typeof args[0] === "object" ? args[0] : { port: args[0], host: typeof args[1] === "string" ? args[1] : "localhost" };
  const host = options.host || "localhost";
  if (!(host === "127.0.0.1" || host === "localhost" || host === "::1")) return settings.network === "open" ? reached() : failed("ENETUNREACH");
  if (settings.loopback === "shared" || own.has(Number(options.port))) return realConnect.apply(net, args);
  return failed("ECONNREFUSED");
}
net.connect = connect;
net.createConnection = connect;
if (settings.hostFiles !== "exposed") {
  const hidden = (target) => {
    const absolute = path.resolve(String(target));
    if (settings.guestRoot && (absolute === settings.guestRoot || absolute.startsWith(settings.guestRoot + path.sep))) return false;
    return ["/Users", "/private/tmp", "/tmp", "/private/var/folders", "/var/folders", "/Volumes"].some((prefix) => absolute === prefix || absolute.startsWith(prefix + "/"));
  };
  for (const name of ["access", "readFile", "stat", "lstat", "readdir"]) {
    const real = fs.promises[name];
    fs.promises[name] = function (target, ...rest) {
      return hidden(target) ? Promise.reject(Object.assign(new Error("ENOENT (simulated VM filesystem)"), { code: "ENOENT" })) : real.call(this, target, ...rest);
    };
  }
}
if (settings.survivors) {
  const kill = process.kill;
  process.kill = function (pid, signal) {
    if (pid < 0 && signal === 0) return true;
    return kill.call(process, pid, signal);
  };
}
const spawnSync = cp.spawnSync;
cp.spawnSync = function (file, args, options) {
  if (file === "/usr/bin/sandbox-exec") {
    return settings.nestedSeatbelt === false
      ? { status: 71, stdout: "", stderr: "sandbox-exec: sandbox_apply: Operation not permitted (simulated)\\n" }
      : { status: 0, stdout: "", stderr: "" };
  }
  return spawnSync.call(this, file, args, options);
};
`;

export interface FakeVm {
  readonly root: string;
  readonly tool: string;
  readonly toolSha256: string;
  readonly imageFiles: readonly PinnedImageFile[];
  readonly imageDigest: string;
  readonly stateDirectory: string;
  readonly driverSha256: string;
  configure(settings: FakeVmSettings): Promise<void>;
  calls(): Promise<{ command: string; args: string[] }[]>;
  vms(): Promise<string[]>;
  cleanup(): Promise<void>;
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export async function createFakeVm(settings: FakeVmSettings = {}): Promise<FakeVm> {
  const root = await mkdtemp(join(await shortTempRoot(), "nwm-"));
  await chmod(root, 0o700);
  const tool = join(root, "fake-vm-tool.mjs");
  const toolBody = TOOL_SOURCE(process.execPath);
  await writeFile(tool, toolBody, { mode: 0o755 });
  await chmod(tool, 0o755);
  await writeFile(join(root, "preload.cjs"), PRELOAD_SOURCE, { mode: 0o644 });
  await mkdir(join(root, "vms"));
  await mkdir(join(root, "images"));
  const imageFiles: PinnedImageFile[] = [];
  for (const [name, body] of [["disk.img", randomBytes(4096)], ["config.json", Buffer.from('{"os":"darwin","fake":true}\n')]] as const) {
    const path = join(root, "images", name);
    await writeFile(path, body, { mode: 0o644 });
    imageFiles.push({ path, sha256: sha256(body) });
  }
  const configure = (next: FakeVmSettings) => writeFile(join(root, "fake-vm.json"), JSON.stringify({ images: [FAKE_IMAGE], ...next }));
  await configure(settings);
  return {
    root,
    tool,
    toolSha256: sha256(toolBody),
    imageFiles,
    imageDigest: vmImageDigest(imageFiles),
    stateDirectory: join(root, "state"),
    driverSha256: sha256(await readFile(DRIVER_PATH)),
    configure,
    calls: async () =>
      (await readFile(join(root, "calls.log"), "utf8").catch(() => ""))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { command: string; args: string[] }),
    vms: async () => (await readdir(join(root, "vms"))).sort(),
    cleanup: () => rm(root, { recursive: true, force: true }),
  };
}

/** A configuration for the real driver over the fake VM. It is never loaded from an operator file, so never trusted. */
export function fakeVmRunnerConfig(vm: FakeVm, overrides: Partial<TrustedRunnerConfig> = {}): TrustedRunnerConfig {
  return {
    schema: RUNNER_CONFIG_SCHEMA,
    id: DRIVER_ID,
    version: DRIVER_VERSION,
    kind: "vm",
    imageDigest: vm.imageDigest,
    command: DRIVER_PATH,
    commandSha256: vm.driverSha256,
    hostWitnessAddress: "127.0.0.1",
    vm: { tool: vm.tool, toolSha256: vm.toolSha256, image: FAKE_IMAGE, imageFiles: vm.imageFiles, stateDirectory: vm.stateDirectory },
    ...overrides,
  };
}
