/**
 * TEST DOUBLE ONLY: a child-process NightWatch server for the pull-the-plug test in app/autopilot.test.ts.
 *
 * It runs the real server, store, monitoring loop, autopilot and run log, but with a scripted cycle runner
 * and investigator (no SonarCloud, model, Omega or Tirion call) and a clock that runs HARNESS_SPEED times
 * faster than real time from a fixed epoch, so a SIGKILL and restart continue the same virtual timeline.
 * Network access is blocked with Omega's network guard.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import type { NormalizedSignal } from "./ingest.js";
import type { InvestigationRunner } from "./investigations.js";
import type { CycleRunner } from "./monitoring.js";
import type { OmegaInvestigationResult } from "./omega-investigator.js";
import { startNightWatch } from "./server.js";

installNetworkGuard();

const dir = process.env.HARNESS_DIR!;
const realEpoch = Number(process.env.HARNESS_REAL_EPOCH);
const virtualEpoch = Date.parse(process.env.HARNESS_VIRTUAL_EPOCH!);
const speed = Number(process.env.HARNESS_SPEED ?? "120");
const cycleDelayMs = Number(process.env.HARNESS_CYCLE_DELAY_MS ?? "1000");
const investigationDelayMs = Number(process.env.HARNESS_INVESTIGATION_DELAY_MS ?? "1500");
const clock = () => new Date(virtualEpoch + (Date.now() - realEpoch) * speed).toISOString();
const sleep = (ms: number) => new Promise((wake) => setTimeout(wake, ms));
const marker = (name: string) => writeFileSync(join(dir, "markers", `${name}-${process.pid}`), clock());

const signal = (): NormalizedSignal => ({
  title: "Synthetic quality gate failing",
  description: "TEST DOUBLE ONLY: scripted signal for the pull-the-plug test.",
  source: "sonarcloud",
  category: "code-quality",
  severity: "warning",
  serviceName: "code:harness",
  environment: "main",
  alertKey: "harness:quality-gate",
  state: "firing",
  occurredAt: clock(),
  labels: {},
  metrics: [],
  isDemo: false,
});

const cycleRunner: CycleRunner = async (cycle) => {
  marker(`cycle-${cycle.index}-${cycle.attempts}`);
  await sleep(cycleDelayMs);
  return { summary: `scripted cycle ${cycle.index}`, runId: null, signals: [signal()] };
};

const investigator: InvestigationRunner = async (_store, incidentId) => {
  marker(`investigation-${incidentId}`);
  await sleep(investigationDelayMs);
  const result: OmegaInvestigationResult = {
    analysis: {
      runId: "run_harness",
      traceId: "trace_harness",
      model: "scripted:harness",
      summary: "TEST DOUBLE ONLY: scripted findings.",
      hypotheses: [{ statement: "Scripted hypothesis", confidence: "low", evidenceIds: [incidentId] }],
      recommendations: [{ action: "Review the scripted finding", requiresHumanApproval: true }],
      validationSteps: ["Scripted validation"],
      toolsCalled: ["get_incident_context"],
      evidenceIds: [incidentId],
      codeInvestigation: { requested: false, reason: "Scripted harness." },
      evidencePath: null,
    },
    tirion: null,
    unavailableEvidence: [],
  };
  return result;
};

const app = await startNightWatch({
  port: 0,
  storePath: join(dir, "store.json"),
  runsDir: join(dir, "runs"),
  env: { PATH: "" },
  importRuns: false,
  autopilot: true,
  liveMonitoring: true,
  investigations: true,
  clock,
  tickMs: 100,
  sessionDurationMinutes: 60,
  sessionIntervalMinutes: 20,
  cycleRunner,
  investigator,
});
process.stdout.write(`READY ${app.port}\n`);
