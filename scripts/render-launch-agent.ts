/**
 * Renders ops/launchd/com.nightwatch.sre.plist.template into a ready-to-install LaunchAgent.
 *
 *   npx tsx scripts/render-launch-agent.ts [--enable-live-monitoring] [--enable-investigations]
 *       [--store <path>] [--port <n>] [--node <path>] [--out <dir>]
 *
 * It writes only inside --out (default ops/launchd/) and prints the launchctl commands; it never
 * installs, loads, or starts anything, and it never copies secrets into the plist.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const LABEL = "com.nightwatch.sre";
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TEMPLATE = join(REPO, "ops", "launchd", `${LABEL}.plist.template`);
const PATH_VALUE = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

export interface RenderOptions {
  readonly node: string;
  readonly repo?: string;
  readonly liveMonitoring?: boolean;
  readonly investigations?: boolean;
  readonly storePath?: string;
  readonly port?: number;
}

function xml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function renderLaunchAgent(options: RenderOptions): string {
  const repo = options.repo ?? REPO;
  for (const [label, value] of [["node", options.node], ["repo", repo], ["store", options.storePath]] as const) {
    if (value !== undefined && !isAbsolute(value)) throw new Error(`${label} must be an absolute path`);
  }
  const environment: [string, string][] = [
    ["NIGHTWATCH_AUTOPILOT", "1"],
    ["PATH", PATH_VALUE],
    ...(options.liveMonitoring ? ([["NIGHTWATCH_ENABLE_LIVE_MONITORING", "1"]] as [string, string][]) : []),
    ...(options.investigations ? ([["NIGHTWATCH_ENABLE_INVESTIGATIONS", "1"]] as [string, string][]) : []),
    ...(options.storePath ? ([["NIGHTWATCH_STORE_PATH", options.storePath]] as [string, string][]) : []),
    ...(options.port !== undefined ? ([["NIGHTWATCH_PORT", String(options.port)]] as [string, string][]) : []),
  ];
  const body = environment.map(([key, value]) => `    <key>${xml(key)}</key>\n    <string>${xml(value)}</string>`).join("\n");
  return readFileSync(TEMPLATE, "utf8")
    .replaceAll("{{NODE}}", xml(options.node))
    .replaceAll("{{REPO}}", xml(repo))
    .replaceAll("{{LOG_DIR}}", xml(join(repo, "runs", "autopilot")))
    .replace("{{ENVIRONMENT}}", body);
}

function main(argv: readonly string[]): void {
  const flags = new Set(argv.filter((arg) => arg.startsWith("--enable-")));
  const value = (name: string): string | undefined => {
    const index = argv.indexOf(name);
    return index >= 0 ? argv[index + 1] : undefined;
  };
  const known = new Set(["--enable-live-monitoring", "--enable-investigations", "--store", "--port", "--node", "--out"]);
  const unknown = argv.filter((arg, index) => arg.startsWith("--") && !known.has(arg) && !known.has(argv[index - 1] ?? ""));
  if (unknown.length > 0) throw new Error(`unknown option(s): ${unknown.join(", ")}`);
  const out = resolve(value("--out") ?? join(REPO, "ops", "launchd"));
  const port = value("--port");
  const store = value("--store");
  const plist = renderLaunchAgent({
    node: value("--node") ?? process.execPath,
    liveMonitoring: flags.has("--enable-live-monitoring"),
    investigations: flags.has("--enable-investigations"),
    ...(store ? { storePath: resolve(store) } : {}),
    ...(port ? { port: Number.parseInt(port, 10) } : {}),
  });
  mkdirSync(out, { recursive: true });
  const target = join(out, `${LABEL}.plist`);
  writeFileSync(target, plist, { mode: 0o644 });
  mkdirSync(join(REPO, "runs", "autopilot"), { recursive: true, mode: 0o700 });
  console.log(`Rendered ${target}`);
  console.log("Install and start it yourself (nothing was installed):");
  console.log(`  plutil -lint "${target}"`);
  console.log(`  cp "${target}" ~/Library/LaunchAgents/${LABEL}.plist`);
  console.log(`  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/${LABEL}.plist`);
  console.log("Stop and remove it:");
  console.log(`  launchctl bootout gui/$(id -u)/${LABEL}`);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`render-launch-agent: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
