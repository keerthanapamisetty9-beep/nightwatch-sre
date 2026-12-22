import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { DRIVER_ID, DRIVER_PATH, DRIVER_VERSION, FAKE_GUEST_SOURCE, PRELOAD_SOURCE, type FakeGuestSettings } from "./isolated-runner-driver.test-support.js";
import { RUNNER_CONFIG_SCHEMA, vmImageDigest, type PinnedImageFile, type TrustedRunnerConfig } from "./isolated-runner.js";
import { shortTempRoot } from "./validation-environment.js";

/**
 * TEST DOUBLE ONLY. A fake `utmctl` for exercising the real UTM adapter (runner/nightwatch-utm-tool.mjs) and the real
 * guest agent (runner/nightwatch-utm-guest-agent.mjs) offline. Its "VMs" are directories; "booting" one starts the
 * real guest agent on this Mac in its simulated-for-tests mode, with the driver test preload simulating a VM's
 * network, filesystem, and Seatbelt isolation. It isolates nothing, so results through it are never trusted.
 */

export const UTM_TOOL_PATH = resolve("runner", "nightwatch-utm-tool.mjs");
export const GUEST_AGENT_PATH = resolve("runner", "nightwatch-utm-guest-agent.mjs");
export const TEMPLATE = "nightwatch-template";
export const PROTOCOL = "nightwatch-utm-mailbox/v1";
export const AGENT_ARGV = ["/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "/usr/local/bin/node", "--input-type=module", "-"];
export const HOST_TOOL_ENV = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", HOME: homedir(), LANG: "C", LC_ALL: "C" };

export interface FakeUtmSettings {
  readonly bootFails?: boolean;
  readonly deleteFails?: boolean;
  /** `manual`: booting starts no guest agent; the test plays the guest through the mailbox. */
  readonly guest?: "agent" | "manual";
  /** Simulated isolation for the guest agent's commands (see FakeGuestSettings). */
  readonly isolation?: FakeGuestSettings;
  /** The configuration `clone` writes into the new VM instead of the template's (to test clone verification). */
  readonly cloneConfig?: string;
}

export type PlistValue = string | number | boolean | { readonly data: string } | readonly PlistValue[] | { readonly [key: string]: PlistValue };

function escapeXml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export function toPlistXml(value: PlistValue): string {
  const render = (item: PlistValue, indent: string): string => {
    if (typeof item === "string") return `${indent}<string>${escapeXml(item)}</string>\n`;
    if (typeof item === "number") return `${indent}<integer>${item}</integer>\n`;
    if (typeof item === "boolean") return `${indent}<${item}/>\n`;
    if (Array.isArray(item)) return item.length === 0 ? `${indent}<array/>\n` : `${indent}<array>\n${item.map((entry) => render(entry, `${indent}\t`)).join("")}${indent}</array>\n`;
    const record = item as Record<string, PlistValue>;
    if (Object.keys(record).length === 1 && typeof record.data === "string") return `${indent}<data>${record.data}</data>\n`;
    return `${indent}<dict>\n${Object.entries(record).map(([key, entry]) => `${indent}\t<key>${escapeXml(key)}</key>\n${render(entry, `${indent}\t`)}`).join("")}${indent}</dict>\n`;
  };
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n${render(value, "")}</plist>\n`;
}

const BOOKMARK = Buffer.from("simulated-mailbox-bookmark").toString("base64");

/** A template configuration the adapter accepts: Apple backend, macOS, no network, one read-write share, no audio. */
export function hardenedTemplateConfig(overrides: Record<string, PlistValue> = {}): Record<string, PlistValue> {
  return {
    Backend: "Apple",
    ConfigurationVersion: 4,
    Display: [{ DynamicResolution: true, HeightPixels: 1200, PixelsPerInch: 80, WidthPixels: 1920 }],
    Drive: [{ Identifier: "SIMULATED-DISK", ImageName: "SIMULATED-DISK.img", Nvme: false, ReadOnly: false }],
    Information: { Icon: "mac", IconCustom: false, Name: TEMPLATE, UUID: "00000000-0000-4000-8000-000000000000" },
    Network: [],
    Serial: [],
    SharedDirectory: [{ Bookmark: { data: BOOKMARK }, ReadOnly: false }],
    System: {
      Architecture: process.arch === "arm64" ? "aarch64" : "x86_64",
      Boot: { OperatingSystem: "macOS", SecureBoot: false, UEFIBoot: false },
      CPUCount: 2,
      MacPlatform: { AuxiliaryStoragePath: "AuxiliaryStorage", HardwareModel: { data: "AAAA" }, MachineIdentifier: { data: "AAAA" } },
      MemorySize: 4096,
    },
    Virtualization: { Audio: false, AudioInput: false, Balloon: true, ClipboardSharing: false, Entropy: true, Keyboard: "Mac", Pointer: "Trackpad" },
    ...overrides,
  };
}

const UTMCTL_SOURCE = (node: string) => `#!${node}
// TEST DOUBLE ONLY: fake utmctl. VMs are directories; booting starts the real guest agent on this Mac, simulated.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const settings = JSON.parse(fs.readFileSync(path.join(root, "fake-utm.json"), "utf8"));
const documents = path.join(root, "Documents");
const [command, ...args] = process.argv.slice(2);
fs.appendFileSync(path.join(root, "calls.log"), JSON.stringify({ command, args }) + "\\n");
const bundle = (name) => path.join(documents, name + ".utm");
const notFound = () => { process.stderr.write("Error from event: Virtual machine not found.\\n"); process.exit(1); };
const fail = (message) => { process.stderr.write(message + "\\n"); process.exit(1); };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === "EPERM"; } };
const pidOf = (name) => { try { return Number(fs.readFileSync(path.join(bundle(name), ".pid"), "utf8")); } catch { return 0; } };
const state = (name) => {
  let value = "stopped";
  try { value = fs.readFileSync(path.join(bundle(name), ".state"), "utf8"); } catch {}
  if (value === "started" && settings.guest !== "manual" && !alive(pidOf(name))) value = "stopped";
  return value;
};
const wait = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const halt = (name) => {
  const pid = pidOf(name);
  if (pid > 0 && alive(pid)) {
    try { process.kill(pid, "SIGTERM"); } catch {}
    for (let waited = 0; alive(pid) && waited < 5000; waited += 50) wait(50);
    try { process.kill(-pid, "SIGKILL"); } catch {}
  }
  fs.rmSync(path.join(bundle(name), ".pid"), { force: true });
  fs.writeFileSync(path.join(bundle(name), ".state"), "stopped");
};
if (command === "status") {
  if (!fs.existsSync(bundle(args[0]))) notFound();
  process.stdout.write(state(args[0]) + "\\n");
} else if (command === "clone") {
  if (args.length !== 3 || args[1] !== "--name") fail("usage: utmctl clone <identifier> --name <name>");
  const [source, , name] = args;
  if (!fs.existsSync(bundle(source))) notFound();
  if (fs.existsSync(bundle(name))) fail("a VM named " + name + " already exists");
  fs.cpSync(bundle(source), bundle(name), { recursive: true });
  for (const entry of [".state", ".pid", "guest", "agent.log"]) fs.rmSync(path.join(bundle(name), entry), { recursive: true, force: true });
  if (settings.cloneConfig) fs.writeFileSync(path.join(bundle(name), "config.plist"), settings.cloneConfig);
} else if (command === "start") {
  const [name, ...flags] = args;
  if (flags.join(" ") !== "--hide") fail("unexpected start options: " + flags.join(" "));
  if (!fs.existsSync(bundle(name))) notFound();
  if (settings.bootFails) fail("boot failed (simulated)");
  if (state(name) !== "stopped") fail("VM " + name + " is already running");
  if (settings.guest !== "manual") {
    const log = fs.openSync(path.join(bundle(name), "agent.log"), "a");
    const child = spawn(process.execPath, [path.join(root, "guest-entry.mjs"), path.join(root, "mailbox"), path.join(bundle(name), "guest"), JSON.stringify(settings.isolation || {}), path.join(root, "preload.cjs")], { detached: true, stdio: ["ignore", log, log] });
    child.unref();
    fs.writeFileSync(path.join(bundle(name), ".pid"), String(child.pid));
  }
  fs.writeFileSync(path.join(bundle(name), ".state"), "started");
} else if (command === "stop") {
  const [name, mode] = args;
  if (!["--force", "--kill"].includes(mode) || args.length !== 2) fail("unexpected stop options");
  if (!fs.existsSync(bundle(name))) notFound();
  halt(name);
} else if (command === "delete") {
  if (!fs.existsSync(bundle(args[0]))) notFound();
  if (settings.deleteFails) fail("delete failed (simulated)");
  if (state(args[0]) !== "stopped") fail("VM is running");
  fs.rmSync(bundle(args[0]), { recursive: true, force: true });
} else if (command === "list") {
  for (const entry of fs.readdirSync(documents)) if (entry.endsWith(".utm")) process.stdout.write(entry.slice(0, -4) + "\\n");
} else {
  fail("unsupported command " + command);
}
`;

const GUEST_ENTRY_SOURCE = (agentUrl: string) => `// TEST DOUBLE ONLY: boots the real guest agent in its simulated-for-tests mode on this Mac.
import fs from "node:fs";
import path from "node:path";
import { runGuestAgent } from ${JSON.stringify(agentUrl)};
${FAKE_GUEST_SOURCE}
const [mailbox, guestDir, isolation, preload] = process.argv.slice(2);
const settings = JSON.parse(isolation);
const guestRoot = arrangeGuest(guestDir, settings, false);
await runGuestAgent({
  mailbox,
  simulatedForTests: true,
  guestRoot,
  pollMs: 50,
  mapArgv: (argv) => {
    const mapped = argv.map((arg) => mapGuestPath(arg, guestDir));
    if (argv.includes("--input-type=module")) mapped.splice(2, 0, "NODE_OPTIONS=--require=" + preload, "FAKE_VM=" + JSON.stringify({ ...settings, guestRoot }));
    return mapped;
  },
  mapAgentSource: (source) => mapAgentText(source, guestDir, settings),
});
`;

export interface FakeUtm {
  readonly root: string;
  readonly utmctl: string;
  readonly documents: string;
  readonly mailbox: string;
  readonly toolState: string;
  readonly driverState: string;
  readonly tool: string;
  readonly toolConfigPath: string;
  configure(settings: FakeUtmSettings): Promise<void>;
  writeTemplateConfig(config: Record<string, PlistValue>): Promise<void>;
  writeToolConfig(overrides?: Record<string, unknown>): Promise<void>;
  toolSha256(): Promise<string>;
  runnerConfig(): Promise<TrustedRunnerConfig>;
  calls(): Promise<{ command: string; args: string[] }[]>;
  /** NightWatch VMs (every VM but the template). */
  vms(): Promise<string[]>;
  cleanup(): Promise<void>;
}

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export async function createFakeUtm(settings: FakeUtmSettings = {}): Promise<FakeUtm> {
  const root = await mkdtemp(join(await shortTempRoot(), "nwu-"));
  await chmod(root, 0o700);
  const dirs = {
    bin: join(root, "bin"),
    documents: join(root, "Documents"),
    mailbox: join(root, "mailbox"),
    toolDir: join(root, "tool"),
    toolState: join(root, "tool-state"),
    driverState: join(root, "driver-state"),
  };
  for (const directory of Object.values(dirs)) {
    await mkdir(directory);
    await chmod(directory, 0o700);
  }
  const utmctl = join(dirs.bin, "utmctl");
  await writeFile(utmctl, UTMCTL_SOURCE(process.execPath), { mode: 0o755 });
  await chmod(utmctl, 0o755);
  await writeFile(join(root, "guest-entry.mjs"), GUEST_ENTRY_SOURCE(pathToFileURL(GUEST_AGENT_PATH).href));
  await writeFile(join(root, "preload.cjs"), PRELOAD_SOURCE);
  await writeFile(join(dirs.mailbox, ".nightwatch-utm-mailbox"), "");
  const template = join(dirs.documents, `${TEMPLATE}.utm`);
  await mkdir(join(template, "Data"), { recursive: true });
  await writeFile(join(template, "Data", "SIMULATED-DISK.img"), "simulated disk\n");
  await writeFile(join(template, "Data", "AuxiliaryStorage"), "simulated nvram\n");
  const tool = join(dirs.toolDir, "nightwatch-utm-tool.mjs");
  const toolSource = (await readFile(UTM_TOOL_PATH, "utf8")).replace(/^#!.*\n/, `#!${process.execPath}\n`);
  await writeFile(tool, toolSource, { mode: 0o755 });
  await chmod(tool, 0o755);
  const toolConfigPath = join(dirs.toolDir, "nightwatch-utm-tool.json");

  const configure = (next: FakeUtmSettings) => writeFile(join(root, "fake-utm.json"), JSON.stringify(next));
  const writeTemplateConfig = (config: Record<string, PlistValue>) => writeFile(join(template, "config.plist"), toPlistXml(config));
  const writeToolConfig = async (overrides: Record<string, unknown> = {}) => {
    await writeFile(
      toolConfigPath,
      `${JSON.stringify({
        schema: "nightwatch-utm-tool-config/v1",
        utmctl,
        utmctlSha256: sha256(await readFile(utmctl)),
        template: TEMPLATE,
        documentsDirectory: dirs.documents,
        mailbox: dirs.mailbox,
        stateDirectory: dirs.toolState,
        ...overrides,
      })}\n`,
      { mode: 0o600 },
    );
    await chmod(toolConfigPath, 0o600);
  };
  await configure(settings);
  await writeTemplateConfig(hardenedTemplateConfig());
  await writeToolConfig();

  const imageFiles = async (): Promise<PinnedImageFile[]> => {
    const files = [join(template, "Data", "SIMULATED-DISK.img"), join(template, "Data", "AuxiliaryStorage"), join(template, "config.plist"), toolConfigPath];
    return Promise.all(files.map(async (path) => ({ path, sha256: sha256(await readFile(path)) })));
  };
  const toolSha256 = async () => sha256(await readFile(tool));

  return {
    root,
    utmctl,
    documents: dirs.documents,
    mailbox: dirs.mailbox,
    toolState: dirs.toolState,
    driverState: dirs.driverState,
    tool,
    toolConfigPath,
    configure,
    writeTemplateConfig,
    writeToolConfig,
    toolSha256,
    runnerConfig: async () => {
      const files = await imageFiles();
      return {
        schema: RUNNER_CONFIG_SCHEMA,
        id: DRIVER_ID,
        version: DRIVER_VERSION,
        kind: "vm",
        imageDigest: vmImageDigest(files),
        command: DRIVER_PATH,
        commandSha256: sha256(await readFile(DRIVER_PATH)),
        hostWitnessAddress: "127.0.0.1",
        vm: { tool, toolSha256: await toolSha256(), image: TEMPLATE, imageFiles: files, stateDirectory: dirs.driverState },
      };
    },
    calls: async () =>
      (await readFile(join(root, "calls.log"), "utf8").catch(() => ""))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { command: string; args: string[] }),
    vms: async () =>
      (await readdir(dirs.documents))
        .filter((entry) => entry.endsWith(".utm") && entry !== `${TEMPLATE}.utm`)
        .map((entry) => entry.slice(0, -4))
        .sort(),
    cleanup: async () => {
      for (const entry of await readdir(dirs.documents).catch(() => [] as string[])) {
        const pid = Number(await readFile(join(dirs.documents, entry, ".pid"), "utf8").catch(() => "0"));
        if (pid > 0) {
          try {
            process.kill(-pid, "SIGKILL");
          } catch {}
        }
      }
      await rm(root, { recursive: true, force: true });
    },
  };
}

export interface ToolAnswer {
  readonly code: number | null;
  readonly stdout: Buffer;
  readonly stderr: string;
}

/** Runs the installed adapter copy exactly as the driver does: minimal environment, optional stdin. */
export function callTool(utm: FakeUtm, args: readonly string[], options: { readonly input?: string | Buffer; readonly killAfterMs?: number } = {}): Promise<ToolAnswer> {
  return new Promise((done) => {
    const child = spawn(utm.tool, [...args], { env: HOST_TOOL_ENV, stdio: ["pipe", "pipe", "pipe"] });
    const out: Buffer[] = [];
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => out.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    if (options.killAfterMs !== undefined) setTimeout(() => child.kill("SIGTERM"), options.killAfterMs);
    child.stdin.on("error", () => undefined);
    child.stdin.end(options.input ?? "");
    child.on("close", (code) => done({ code, stdout: Buffer.concat(out), stderr }));
  });
}

/** Starts the adapter's long-running `run` for a VM in the background, as the driver does. */
export function startRun(utm: FakeUtm, name: string): { readonly exited: Promise<number | null> } {
  const child = spawn(utm.tool, ["run", name, "--no-graphics", "--net-softnet"], { env: HOST_TOOL_ENV, stdio: "ignore" });
  return { exited: new Promise((done) => child.on("close", (code) => done(code))) };
}
