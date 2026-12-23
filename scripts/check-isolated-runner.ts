/**
 * Real (not simulated) discovery and preflight of the operator's isolated runner on this machine.
 *
 * Reads only the operator's runner configuration (NIGHTWATCH_ISOLATED_RUNNER_CONFIG or the default path), and if
 * a runner is configured, runs its preflight probes. No candidate code is staged or transferred, no approval is
 * read or used, and nothing is installed or provisioned. VM tools found on PATH are listed for information only;
 * they are never used or trusted without a configuration.
 *
 *   npm run check:isolated-runner
 */
import { createHash } from "node:crypto";
import { access, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { redactSecrets } from "../credentials.js";
import { DEFAULT_RUNNER_CONFIG_PATH, RUNNER_REQUIREMENT, discoverTrustedRunner, isolatedRunnerEnvironment } from "../isolated-runner.js";

const VM_TOOLS = ["tart", "utmctl", "anka", "prlctl", "vmrun", "VBoxManage", "orb", "limactl"];
const MACOS_DRIVER = resolve("runner", "nightwatch-macos-runner.mjs");
const SEARCH_PATH = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/Applications/UTM.app/Contents/MacOS"];

async function installedVmTools(): Promise<string[]> {
  const found: string[] = [];
  for (const tool of VM_TOOLS) {
    for (const directory of SEARCH_PATH) {
      if (await access(join(directory, tool)).then(() => true, () => false)) found.push(join(directory, tool));
    }
  }
  return found;
}

async function main(): Promise<void> {
  const configPath = process.env.NIGHTWATCH_ISOLATED_RUNNER_CONFIG?.trim() || DEFAULT_RUNNER_CONFIG_PATH;
  const discovery = await discoverTrustedRunner(configPath);
  const preflight = await isolatedRunnerEnvironment({ runner: discovery }).preflight!();
  const report = {
    kind: "real-isolated-runner-preflight",
    simulated: false,
    host: { platform: process.platform, arch: process.arch },
    configPath,
    configured: "config" in discovery,
    runner: "config" in discovery ? { id: discovery.config.id, version: discovery.config.version, kind: discovery.config.kind, imageDigest: discovery.config.imageDigest } : null,
    preflight,
    vmToolsOnThisMac: await installedVmTools(),
    // The driver an operator would pin as `command`/`commandSha256` once a VM image exists.
    macosDriver: { path: MACOS_DRIVER, sha256: createHash("sha256").update(await readFile(MACOS_DRIVER)).digest("hex") },
    requirement: RUNNER_REQUIREMENT,
  };
  console.log(redactSecrets(JSON.stringify(report, null, 2)));
  if (preflight.status !== "passed") process.exitCode = 2;
}

main().catch((error: unknown) => {
  console.error(redactSecrets(error instanceof Error ? error.message : String(error)));
  process.exitCode = 1;
});
