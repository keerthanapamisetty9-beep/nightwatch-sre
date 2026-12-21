import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { MAX_AUTOPILOT_ATTEMPTS, nextEligibleIncident, reportPath } from "./autopilot.js";
import { generateDemoIncident } from "./demo.js";
import { ingest, type NormalizedSignal } from "./ingest.js";
import { startIncidentInvestigation, type InvestigationRunner } from "./investigations.js";
import type { CycleRunner } from "./monitoring.js";
import type { OmegaInvestigationResult } from "./omega-investigator.js";
import { RunLog } from "./run-log.js";
import { startNightWatch } from "./server.js";
import { NightWatchStore } from "./store.js";
import { readRunLog } from "../scripts/pull-the-plug.js";
import { renderLaunchAgent } from "../scripts/render-launch-agent.js";

installNetworkGuard();

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "..");
const START = Date.parse("2026-12-21T00:00:00.000Z");

type App = Awaited<ReturnType<typeof startNightWatch>>;

class VirtualClock {
  constructor(public t = START) {}
  readonly now = () => new Date(this.t).toISOString();
  advanceMinutes(minutes: number): void {
    this.t += minutes * 60_000;
  }
}

function liveSignal(clock: VirtualClock, overrides: Partial<NormalizedSignal> = {}): NormalizedSignal {
  return {
    title: "Synthetic quality gate failing",
    description: "Scripted test signal.",
    source: "sonarcloud",
    category: "code-quality",
    severity: "warning",
    serviceName: "code:test",
    environment: "main",
    alertKey: "test:quality-gate",
    state: "firing",
    occurredAt: clock.now(),
    labels: {},
    metrics: [],
    isDemo: false,
    ...overrides,
  };
}

function stubResult(incidentId: string): OmegaInvestigationResult {
  return {
    analysis: {
      runId: "run_test",
      traceId: "trace_test",
      model: "scripted:test",
      summary: "Scripted findings.",
      hypotheses: [{ statement: "Scripted hypothesis", confidence: "low", evidenceIds: [incidentId] }],
      recommendations: [{ action: "Review the change", requiresHumanApproval: true }],
      validationSteps: ["Re-run the gate"],
      toolsCalled: ["get_incident_context"],
      evidenceIds: [incidentId],
      codeInvestigation: { requested: false, reason: "Scripted test." },
      evidencePath: null,
    },
    tirion: null,
    unavailableEvidence: [],
  };
}

const recordingInvestigator = (calls: string[]): InvestigationRunner => async (_store, incidentId) => {
  calls.push(incidentId);
  return stubResult(incidentId);
};

async function withDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-autopilot-test-"));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function startApp(dir: string, clock: VirtualClock, options: Partial<Parameters<typeof startNightWatch>[0]> = {}): Promise<App> {
  return startNightWatch({
    port: 0,
    storePath: join(dir, "store.json"),
    runsDir: join(dir, "runs"),
    env: { PATH: "" },
    importRuns: false,
    autopilot: true,
    liveMonitoring: true,
    investigations: true,
    clock: clock.now,
    tickMs: 3_600_000,
    sessionDurationMinutes: 60,
    sessionIntervalMinutes: 30,
    ...options,
  });
}

/** Drives one monitoring tick and one autopilot tick and waits for everything they started. */
async function settle(app: App): Promise<void> {
  for (let round = 0; round < 3; round += 1) {
    await app.monitoring.tick();
    await app.autopilot!.tick();
    await app.autopilot!.settled();
  }
}

function logLines(dir: string) {
  return readRunLog(join(dir, "runs", "autopilot", "autopilot.jsonl"));
}

/* ---------- Normal operation ---------- */

test("autopilot: starts the session, investigates the detected incident, and writes the Morning Report at completion", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const calls: string[] = [];
    const cycleRunner: CycleRunner = async (cycle) => ({ summary: `cycle ${cycle.index}`, runId: null, signals: [liveSignal(clock)] });
    const app = await startApp(dir, clock, { cycleRunner, investigator: recordingInvestigator(calls) });
    try {
      await settle(app);
      const session = app.store.read().monitoring!;
      assert.equal(session.status, "running");
      assert.equal(session.cycles[0]!.status, "succeeded");
      assert.ok(app.store.read().activity.some((event) => event.category === "monitoring" && event.source === "nightwatch" && /session started/.test(event.message)));

      const [incident] = app.store.read().incidents;
      assert.equal(incident!.investigationStatus, "completed");
      assert.deepEqual(calls, [incident!.id]);
      const investigation = app.store.read().investigations[0]!;
      assert.equal(investigation.timeline[0]!.message, "Investigation started automatically by the NightWatch autopilot");
      assert.deepEqual(investigation.safety.applyAuthorized, false);
      assert.ok(investigation.omegaAnalysis!.recommendations.every((entry) => entry.requiresHumanApproval === true));

      clock.advanceMinutes(30);
      await settle(app);
      assert.equal(app.store.read().incidents.length, 1, "the repeated signal folds into the same incident");
      assert.equal(app.store.read().incidents[0]!.occurrenceCount, 2);
      assert.deepEqual(calls, [incident!.id], "a completed investigation is never repeated");

      clock.advanceMinutes(31);
      await settle(app);
      const done = app.store.read().monitoring!;
      assert.equal(done.status, "completed");
      assert.equal(app.store.read().reports.length, 1);
      const report = app.store.read().reports[0]!;
      assert.equal(done.reportId, report.id);
      assert.equal(await readFile(reportPath(join(dir, "runs", "reports"), report.id), "utf8"), report.markdown);

      await app.autopilot!.writeReport(done.id);
      await settle(app);
      assert.equal(app.store.read().reports.length, 1, "the report is generated once per session");

      const lines = logLines(dir);
      const types = new Set(lines.map((line) => line.type));
      for (const type of ["boot", "session_started", "cycle_started", "cycle_succeeded", "incident", "investigation_started", "investigation_completed", "heartbeat", "session_completed", "report"]) {
        assert.ok(types.has(type), `run log has ${type}`);
      }
      assert.equal(lines.filter((line) => line.type === "report").length, 1);
      assert.ok(lines.every((line, index) => index === 0 || line.ts >= lines[index - 1]!.ts), "run log is in time order");
      assert.equal(new Set(lines.map((line) => line.sessionId).filter(Boolean)).size, 1);
    } finally {
      await app.close();
    }
  });
});

/* ---------- Duplicate prevention ---------- */

test("autopilot: one investigation per incident, one at a time; demo incidents are left to operators", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const seed = new NightWatchStore(join(dir, "store.json"));
    await generateDemoIncident(seed, { template: "http-500-rate", now: clock.now() });
    await ingest(seed, "application", { service: "payments", message: "DB timeout", level: "error" }, clock.now());

    const calls: string[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolveGate) => (release = resolveGate));
    const investigator: InvestigationRunner = async (_store, incidentId) => {
      calls.push(incidentId);
      if (calls.length === 1) await gate;
      return stubResult(incidentId);
    };
    const app = await startApp(dir, clock, { liveMonitoring: false, investigator });
    try {
      const live = app.store.read().incidents.find((incident) => !incident.isDemo)!;
      const demo = app.store.read().incidents.find((incident) => incident.isDemo)!;
      assert.deepEqual(calls, [live.id], "boot investigates the live incident immediately");

      clock.advanceMinutes(1);
      await ingest(app.store, "application", { service: "billing", message: "Queue backlog", level: "error" }, clock.now());
      for (let round = 0; round < 3; round += 1) await app.autopilot!.tick();
      assert.deepEqual(calls, [live.id], "no second investigation starts while one is running");

      release();
      await app.autopilot!.settled();
      await settle(app);
      const second = app.store.read().incidents.find((incident) => incident.service === "billing")!;
      assert.deepEqual(calls, [live.id, second.id]);
      await settle(app);
      assert.equal(calls.length, 2, "completed incidents are never re-investigated");
      assert.equal(app.store.read().incidents.find((incident) => incident.id === demo.id)!.investigationStatus, "none");
      assert.equal(logLines(dir).filter((line) => line.type === "error").length, 0, "a busy agent is not an error");
      assert.ok(logLines(dir).some((line) => line.type === "blocked" && /NIGHTWATCH_ENABLE_LIVE_MONITORING=1/.test(String(line.reason))));
      assert.equal(app.store.read().monitoring, null, "the autopilot never bypasses the live-monitoring flag");
    } finally {
      await app.close();
    }
  });
});

test("autopilot: picks demo incidents only when NIGHTWATCH_AUTOPILOT_INCLUDE_DEMO is set", async () => {
  await withDir(async (dir) => {
    const store = new NightWatchStore(join(dir, "store.json"));
    await generateDemoIncident(store, { template: "http-500-rate" });
    assert.equal(nextEligibleIncident(store.read(), false), undefined);
    assert.equal(nextEligibleIncident(store.read(), true)!.isDemo, true);
  });
});

/* ---------- Interrupted investigations ---------- */

/** A store snapshot taken while an investigation was running, as a SIGKILL would leave it. */
async function snapshotMidInvestigation(dir: string, clock: VirtualClock): Promise<string> {
  const live = new NightWatchStore(join(dir, "live.json"));
  await ingest(live, "application", { service: "payments", message: "DB timeout", level: "error" }, clock.now());
  let release!: () => void;
  const gate = new Promise<void>((resolveGate) => (release = resolveGate));
  const started = await startIncidentInvestigation(live, live.read().incidents[0]!.id, {
    enabled: true,
    now: clock.now,
    artifactsDir: join(dir, "scratch"),
    investigator: async (_store, incidentId) => {
      await gate;
      return stubResult(incidentId);
    },
  });
  assert.equal(started.ok, true);
  await copyFile(join(dir, "live.json"), join(dir, "store.json"));
  release();
  if (started.ok) await started.done;
  return live.read().incidents[0]!.id;
}

test("autopilot: an investigation interrupted by a crash is re-run automatically, at most twice in total", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const incidentId = await snapshotMidInvestigation(dir, clock);
    const calls: string[] = [];
    const app = await startApp(dir, clock, { liveMonitoring: false, investigator: recordingInvestigator(calls) });
    try {
      await settle(app);
      const boot = logLines(dir).find((line) => line.type === "boot")!;
      assert.equal(boot.interruptedInvestigations, 1);
      const records = app.store.read().investigations.filter((entry) => entry.incidentId === incidentId);
      assert.deepEqual(records.map((entry) => entry.status), ["failed", "completed"]);
      assert.match(records[0]!.error!, /restarted while this investigation was running/);
      assert.deepEqual(calls, [incidentId]);
      assert.equal(logLines(dir).find((line) => line.type === "investigation_started")!.attempt, 2);
    } finally {
      await app.close();
    }
  });

  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const incidentId = await snapshotMidInvestigation(dir, clock);
    let calls = 0;
    const app = await startApp(dir, clock, {
      liveMonitoring: false,
      investigator: async () => {
        calls += 1;
        throw new Error("scripted model failure");
      },
    });
    try {
      await settle(app);
      await settle(app);
      assert.equal(calls, 1, "after the crash, one retry runs and then the incident is left for an operator");
      const records = app.store.read().investigations.filter((entry) => entry.incidentId === incidentId);
      assert.equal(records.length, MAX_AUTOPILOT_ATTEMPTS);
      assert.equal(app.store.read().incidents[0]!.investigationStatus, "failed");
      assert.ok(logLines(dir).some((line) => line.type === "investigation_failed" && /scripted model failure/.test(String(line.error))));
    } finally {
      await app.close();
    }
  });
});

/* ---------- Report generation ---------- */

test("autopilot: a session that completed while the server was down gets its report on boot, and a failed report write is retried without a duplicate", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const cycleRunner: CycleRunner = async () => ({ summary: "ok", runId: null });
    const first = await startApp(dir, clock, { cycleRunner, investigator: recordingInvestigator([]) });
    await settle(first);
    await first.close();

    clock.advanceMinutes(90);
    await writeFile(join(dir, "runs", "reports"), "not a directory");
    const second = await startApp(dir, clock, { cycleRunner, investigator: recordingInvestigator([]) });
    try {
      await settle(second);
      const session = second.store.read().monitoring!;
      assert.equal(session.status, "completed");
      assert.equal(second.store.read().reports.length, 1, "the report was generated even though writing its file failed");
      assert.ok(logLines(dir).some((line) => line.type === "error" && line.where === "report"));

      await rm(join(dir, "runs", "reports"));
      await settle(second);
      assert.equal(second.store.read().reports.length, 1, "the retry reuses the stored report");
      const report = second.store.read().reports[0]!;
      assert.equal(await readFile(reportPath(join(dir, "runs", "reports"), report.id), "utf8"), report.markdown);
      assert.equal(session.reportId, report.id);
    } finally {
      await second.close();
    }

    const third = await startApp(dir, clock, { cycleRunner, investigator: recordingInvestigator([]) });
    try {
      await settle(third);
      assert.equal(third.store.read().reports.length, 1, "a reboot after the report never generates another");
      assert.equal(third.store.read().monitoring!.status, "completed", "a completed session is not restarted");
    } finally {
      await third.close();
    }
  });
});

/* ---------- Failure handling ---------- */

test("autopilot: a failing cycle is retried once, a hung cycle times out, and both are logged", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    let attempts = 0;
    const app = await startApp(dir, clock, {
      investigator: recordingInvestigator([]),
      cycleRunner: async () => {
        attempts += 1;
        throw new Error("scripted SonarCloud outage");
      },
    });
    try {
      await settle(app);
      await settle(app);
      assert.equal(attempts, 2);
      const cycle = app.store.read().monitoring!.cycles[0]!;
      assert.deepEqual([cycle.status, cycle.attempts], ["failed", 2]);
      assert.equal(logLines(dir).filter((line) => line.type === "cycle_failed").length, 2);
    } finally {
      await app.close();
    }
  });

  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const app = await startApp(dir, clock, {
      investigator: recordingInvestigator([]),
      cycleTimeoutMs: 50,
      cycleRunner: () => new Promise(() => undefined),
    });
    try {
      await settle(app);
      const cycle = app.store.read().monitoring!.cycles[0]!;
      assert.equal(cycle.status, "failed");
      assert.match(cycle.error!, /exceeded its 50 ms limit/);
      assert.ok(logLines(dir).some((line) => line.type === "cycle_timeout"));
    } finally {
      await app.close();
    }
  });
});

test("store: an unreadable store is rebuilt from its backup; stale temp files are removed", async () => {
  await withDir(async (dir) => {
    const path = join(dir, "store.json");
    const store = new NightWatchStore(path);
    await ingest(store, "application", { service: "payments", message: "one", level: "error" }, new Date(START).toISOString());
    await ingest(store, "application", { service: "billing", message: "two", level: "error" }, new Date(START).toISOString());
    assert.ok(existsSync(`${path}.bak`));

    await writeFile(path, "{ truncated by power loss");
    await writeFile(`${path}.123.abc.tmp`, "partial");
    const recovered = new NightWatchStore(path);
    assert.equal(recovered.recoveredFrom!.reason, "unparseable");
    assert.ok(recovered.read().incidents.length >= 1, "data comes from the backup");
    assert.ok(existsSync(recovered.recoveredFrom!.corruptCopy!), "the corrupt file is kept for inspection");
    assert.equal(readdirSync(dir).some((name) => name.endsWith(".tmp")), false);

    const clock = new VirtualClock();
    await writeFile(path, "not json");
    const app = await startApp(dir, clock, { liveMonitoring: false, investigator: recordingInvestigator([]) });
    try {
      const boot = logLines(dir).find((line) => line.type === "boot")!;
      assert.equal((boot.storeRecoveredFrom as { reason: string }).reason, "unparseable");
    } finally {
      await app.close();
    }

    await rm(path);
    assert.equal(new NightWatchStore(path).recoveredFrom!.reason, "missing", "a missing store with a backup is restored");

    await writeFile(path, "bad");
    await writeFile(`${path}.bak`, "also bad");
    assert.throws(() => new NightWatchStore(path), /unreadable .* backup is unusable/);
  });
});

test("autopilot: off by default; the run log redacts secrets and is append-only", async () => {
  await withDir(async (dir) => {
    const clock = new VirtualClock();
    const app = await startApp(dir, clock, { autopilot: undefined, env: { PATH: "" }, investigator: recordingInvestigator([]) });
    try {
      assert.equal(app.autopilot, null);
      assert.equal(app.store.read().monitoring, null);
      assert.equal(existsSync(join(dir, "runs")), false, "nothing is written without the flag");
    } finally {
      await app.close();
    }

    const previous = process.env.SONAR_TOKEN;
    process.env.SONAR_TOKEN = "sonar-canary-secret-value-0001";
    try {
      const log = new RunLog(join(dir, "log.jsonl"), clock.now);
      log.append({ type: "error", error: "token sonar-canary-secret-value-0001 and Bearer abc.def-123" });
      log.append({ type: "heartbeat" });
      const body = await readFile(join(dir, "log.jsonl"), "utf8");
      assert.doesNotMatch(body, /sonar-canary-secret-value-0001|abc\.def-123/);
      assert.equal(body.trim().split("\n").length, 2);
      assert.deepEqual(body.trim().split("\n").map((line) => JSON.parse(line).type), ["error", "heartbeat"]);
    } finally {
      if (previous === undefined) delete process.env.SONAR_TOKEN;
      else process.env.SONAR_TOKEN = previous;
    }
  });
});

test("autopilot: never reaches approval, patch, coding, or validation code", async () => {
  for (const file of ["autopilot.ts", "run-log.ts"]) {
    const source = await readFile(join(HERE, file), "utf8");
    const imports = [...source.matchAll(/from "([^"]+)"/g)].map((match) => match[1]!);
    for (const forbidden of [/approv/, /patch/, /coding/, /validation/, /tirion/, /sonar-/]) {
      assert.equal(imports.some((name) => forbidden.test(name)), false, `${file} imports nothing matching ${forbidden}`);
    }
  }
});

/* ---------- Supervision ---------- */

test("LaunchAgent: renders a valid plist with KeepAlive under caffeinate and no secrets", async () => {
  await withDir(async (dir) => {
    const plist = renderLaunchAgent({ node: "/usr/local/bin/node", repo: "/Users/example/nightwatch-sre", liveMonitoring: true, investigations: true });
    for (const needle of ["/usr/bin/caffeinate", "<key>KeepAlive</key>", "<key>RunAtLoad</key>", "NIGHTWATCH_AUTOPILOT", "NIGHTWATCH_ENABLE_LIVE_MONITORING", "/Users/example/nightwatch-sre/runs/autopilot/server.log"]) {
      assert.ok(plist.includes(needle), needle);
    }
    assert.doesNotMatch(plist, /\{\{|SONAR_TOKEN|GEMINI|GOOGLE_API_KEY|INGEST_TOKEN/);
    assert.doesNotMatch(renderLaunchAgent({ node: "/usr/local/bin/node" }), /ENABLE_LIVE_MONITORING|ENABLE_INVESTIGATIONS/, "live flags are opt-in");
    const target = join(dir, "agent.plist");
    await writeFile(target, plist);
    execFileSync("/usr/bin/plutil", ["-lint", target]);
    assert.throws(() => renderLaunchAgent({ node: "node" }), /absolute/);
  });
});

/* ---------- Pull the plug ---------- */

function spawnHarness(dir: string, env: Record<string, string>): Promise<{ child: ChildProcess; port: number }> {
  const child = spawn(process.execPath, ["--import", "tsx", join(HERE, "autopilot-harness.test-support.ts")], {
    cwd: REPO,
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: process.env.HOME ?? dir, HARNESS_DIR: dir, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr!.on("data", (chunk) => (stderr += chunk));
  return new Promise((resolveReady, reject) => {
    let stdout = "";
    const timer = setTimeout(() => reject(new Error(`harness did not start: ${stderr}`)), 30_000);
    child.stdout!.on("data", (chunk) => {
      stdout += chunk;
      const match = /READY (\d+)/.exec(stdout);
      if (match) {
        clearTimeout(timer);
        resolveReady({ child, port: Number(match[1]) });
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`harness exited ${code}: ${stderr}`));
    });
  });
}

async function waitFor<T>(what: string, probe: () => T | undefined | false | Promise<T | undefined | false>, timeoutMs = 45_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((wake) => setTimeout(wake, 25));
  }
}

function sigkill(child: ChildProcess): Promise<void> {
  return new Promise((resolveExit) => {
    child.once("exit", () => resolveExit());
    child.kill("SIGKILL");
  });
}

test("pull the plug: SIGKILL mid-investigation and mid-cycle; restarts resume the same session, retry the interrupted work, and finish with one report", { timeout: 120_000 }, async () => {
  await withDir(async (dir) => {
    await mkdir(join(dir, "markers"));
    const env = {
      HARNESS_REAL_EPOCH: String(Date.now()),
      HARNESS_VIRTUAL_EPOCH: new Date(START).toISOString(),
      HARNESS_SPEED: "120",
      HARNESS_CYCLE_DELAY_MS: "1000",
      HARNESS_INVESTIGATION_DELAY_MS: "1500",
    };
    const markers = () => readdirSync(join(dir, "markers"));
    const alive: ChildProcess[] = [];
    try {
      const first = await spawnHarness(dir, env);
      alive.push(first.child);
      await waitFor("the first investigation", () => markers().some((name) => name.startsWith("investigation-INC-0001-")));
      await sigkill(first.child);

      const second = await spawnHarness(dir, env);
      alive.push(second.child);
      const secondPid = second.child.pid!;
      await waitFor("cycle 2 in the restarted server", () => markers().includes(`cycle-1-1-${secondPid}`));
      await sigkill(second.child);

      const third = await spawnHarness(dir, env);
      alive.push(third.child);
      const reportsDir = join(dir, "runs", "reports");
      await waitFor("the Morning Report", () => existsSync(reportsDir) && readdirSync(reportsDir).some((name) => name.endsWith(".md")));
      const session = await waitFor("the completed session in the API", async () => {
        const body = (await (await fetch(`http://127.0.0.1:${third.port}/api/monitoring/session`)).json()) as { session: { status: string } };
        return body.session.status === "completed" ? body.session : undefined;
      });
      assert.equal(session.status, "completed");
      await sigkill(third.child);

      const lines = logLines(dir);
      const raw = (await readFile(join(dir, "runs", "autopilot", "autopilot.jsonl"), "utf8")).trim().split("\n");
      assert.equal(lines.length, raw.length, "every run-log line survived both kills intact");
      const boots = lines.filter((line) => line.type === "boot");
      assert.deepEqual(boots.map((line) => line.pid), [first.child.pid, secondPid, third.child.pid]);
      assert.equal(boots[1]!.interruptedInvestigations, 1);
      assert.equal(boots[1]!.interruptedSession, true);
      assert.equal(boots[2]!.interruptedSession, true);
      const recovered = lines.filter((line) => line.type === "recovered");
      assert.deepEqual(recovered.map((line) => line.pid), [secondPid, third.child.pid]);
      assert.equal(recovered[1]!.interruptedCycle, 2);
      assert.equal(new Set(lines.map((line) => line.sessionId).filter(Boolean)).size, 1, "one session across all restarts");

      const store = new NightWatchStore(join(dir, "store.json"));
      assert.equal(store.recoveredFrom, null);
      const data = store.read();
      const monitoring = data.monitoring!;
      assert.equal(monitoring.status, "completed");
      assert.deepEqual([monitoring.cycles[1]!.status, monitoring.cycles[1]!.attempts], ["succeeded", 2], "the cycle killed mid-run was retried");
      assert.equal(data.incidents.length, 1, "repeated signals never duplicate the incident");
      const investigations = data.investigations.filter((entry) => entry.incidentId === data.incidents[0]!.id);
      assert.deepEqual(investigations.map((entry) => entry.status), ["failed", "completed"]);
      assert.match(investigations[0]!.error!, /restarted/);
      assert.equal(data.reports.length, 1);
      assert.equal(monitoring.reportId, data.reports[0]!.id);
      assert.equal(await readFile(reportPath(reportsDir, data.reports[0]!.id), "utf8"), data.reports[0]!.markdown);
      assert.equal(lines.filter((line) => line.type === "report").length, 1);
      assert.equal((await readdir(dir)).some((name) => name.endsWith(".tmp")), false);
    } finally {
      for (const child of alive) if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    }
  });
});

test("pull-the-plug script: a line cut short by a kill is skipped, not fatal", async () => {
  await withDir(async (dir) => {
    const path = join(dir, "log.jsonl");
    await writeFile(path, `${JSON.stringify({ ts: "t", pid: 1, type: "boot", sessionId: null })}\n{"ts":"t","pid":1,"ty`);
    assert.deepEqual(readRunLog(path).map((line) => line.type), ["boot"]);
  });
});
