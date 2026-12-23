/**
 * Pull-the-plug recovery check for a supervised NightWatch run (LaunchAgent + NIGHTWATCH_AUTOPILOT=1).
 *
 *   npx tsx scripts/pull-the-plug.ts [--log runs/autopilot/autopilot.jsonl] [--port 4317] [--timeout-seconds 120]
 *
 * It SIGKILLs the running server (no shutdown handler runs, exactly like losing power to the process),
 * then waits for launchd to restart it and checks, from the run log and the local API, that the same
 * monitoring session was resumed automatically. It talks only to 127.0.0.1 and changes nothing else.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

interface LogLine {
  readonly ts: string;
  readonly pid: number;
  readonly type: string;
  readonly sessionId: string | null;
  readonly [key: string]: unknown;
}

export function readRunLog(path: string): LogLine[] {
  const lines: LogLine[] = [];
  for (const raw of readFileSync(path, "utf8").split("\n")) {
    if (raw.trim() === "") continue;
    try {
      lines.push(JSON.parse(raw) as LogLine);
    } catch {
      // A line cut short by the kill itself is expected and skipped.
    }
  }
  return lines;
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function session(port: number): Promise<{ id: string; status: string } | null> {
  try {
    const response = await fetch(`http://127.0.0.1:${port}/api/monitoring/session`);
    if (!response.ok) return null;
    const body = (await response.json()) as { session: { id: string; status: string } | null };
    return body.session;
  } catch {
    return null;
  }
}

const sleep = (ms: number) => new Promise((wake) => setTimeout(wake, ms));

export async function pullThePlug(options: { readonly log: string; readonly port: number; readonly timeoutMs: number }): Promise<{ ok: boolean; lines: string[] }> {
  const report: string[] = [];
  const fail = (message: string) => ({ ok: false, lines: [...report, `FAIL: ${message}`] });
  const before = readRunLog(options.log);
  const boot = before.filter((line) => line.type === "boot").at(-1);
  if (!boot) return fail(`no boot line in ${options.log}; is the autopilot running?`);
  if (!alive(boot.pid)) return fail(`the last booted server (pid ${boot.pid}) is not running`);
  const current = await session(options.port);
  if (!current || current.status !== "running") return fail(`the monitoring session must be running before the test (it is ${current?.status ?? "unavailable"})`);
  report.push(`Server pid ${boot.pid}, session ${current.id} running.`);

  const killedAt = Date.now();
  process.kill(boot.pid, "SIGKILL");
  for (let waited = 0; alive(boot.pid) && waited < 5_000; waited += 100) await sleep(100);
  if (alive(boot.pid)) return fail(`pid ${boot.pid} survived SIGKILL`);
  report.push(`SIGKILL sent at ${new Date(killedAt).toISOString()}; pid ${boot.pid} is gone.`);

  const deadline = killedAt + options.timeoutMs;
  while (Date.now() < deadline) {
    await sleep(1_000);
    const after = readRunLog(options.log).slice(before.length);
    const reboot = after.find((line) => line.type === "boot" && line.pid !== boot.pid);
    const recovered = reboot ? after.find((line) => line.type === "recovered" && line.pid === reboot.pid) : undefined;
    if (!reboot || !recovered) continue;
    const resumed = await session(options.port);
    if (!resumed) continue;
    if (resumed.id !== current.id) return fail(`a different session (${resumed.id}) is running after restart`);
    if (resumed.status !== "running") return fail(`session ${resumed.id} is ${resumed.status} after restart`);
    report.push(`Restarted as pid ${reboot.pid} after ${((Date.parse(reboot.ts) - killedAt) / 1000).toFixed(1)} s (run-log time).`);
    report.push(`Session ${resumed.id} resumed automatically${recovered.interruptedCycle ? `; interrupted cycle ${String(recovered.interruptedCycle)} will be retried` : ""}.`);
    return { ok: true, lines: [...report, "PASS"] };
  }
  return fail(`no restart with an automatic resume within ${options.timeoutMs / 1000} s (is the LaunchAgent loaded?)`);
}

async function main(argv: readonly string[]): Promise<void> {
  const value = (name: string, fallback: string) => {
    const index = argv.indexOf(name);
    return index >= 0 && argv[index + 1] ? argv[index + 1]! : fallback;
  };
  const result = await pullThePlug({
    log: resolve(value("--log", "runs/autopilot/autopilot.jsonl")),
    port: Number.parseInt(value("--port", process.env.NIGHTWATCH_PORT ?? "4317"), 10),
    timeoutMs: Number.parseInt(value("--timeout-seconds", "120"), 10) * 1000,
  });
  for (const line of result.lines) console.log(line);
  process.exit(result.ok ? 0 : 1);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  await main(process.argv.slice(2));
}
