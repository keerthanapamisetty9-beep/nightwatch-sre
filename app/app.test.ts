import assert from "node:assert/strict";
import { mkdtemp, readdir, rm, stat, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { DEMO_RESET_CONFIRMATION, generateDemoIncident, generateDemoScenario, resetDemoData } from "./demo.js";
import {
  INVESTIGATIONS_FLAG,
  LEGACY_AGENT_RUNS_FLAG,
  LIVE_MONITORING_FLAG,
  investigationsEnabled,
  liveMonitoringEnabled,
} from "./feature-flags.js";
import { fingerprintFor, inferCategory, ingest, normalizeSeverity, parseIngestPayload, sanitizePayload } from "./ingest.js";
import { integrationStatus, validateIngestTokenConfig } from "./integrations.js";
import type { TirionAnalysis } from "./domain.js";
import { importRunEvidence, startIncidentInvestigation, type InvestigationRunner } from "./investigations.js";
import { OmegaInvestigationError, type OmegaInvestigationResult } from "./omega-investigator.js";
import { MonitoringController, type CycleRunner } from "./monitoring.js";
import { dashboard, incidentDetail, listActivity, listIncidents, listServices, updateIncident } from "./queries.js";
import { buildMorningReport, generateMorningReport } from "./reports.js";
import { startNightWatch } from "./server.js";
import { NightWatchStore } from "./store.js";

installNetworkGuard();

const NOW = "2026-12-18T03:00:00.000Z";

async function withStore<T>(fn: (store: NightWatchStore, dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-app-test-"));
  try {
    return await fn(new NightWatchStore(join(dir, "store.json")), dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function promAlert(overrides: Record<string, unknown> = {}, labels: Record<string, string> = {}) {
  return {
    alerts: [
      {
        status: "firing",
        labels: { alertname: "HighLatency", service: "checkout-api", severity: "warning", ...labels },
        annotations: { summary: "Checkout p99 latency above 2s", description: "p99 latency is 2.4s" },
        startsAt: "2026-12-18T02:50:00Z",
        ...overrides,
      },
    ],
  };
}

/* ---------- Validation and normalization ---------- */

test("normalizes a Prometheus alert into a signal", () => {
  const parsed = parseIngestPayload("prometheus", promAlert(), NOW);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const [signal] = parsed.signals;
  assert.equal(signal!.serviceName, "checkout-api");
  assert.equal(signal!.severity, "warning");
  assert.equal(signal!.category, "latency");
  assert.equal(signal!.state, "firing");
  assert.equal(signal!.occurredAt, "2026-12-18T02:50:00.000Z");
  assert.equal(signal!.isDemo, false);
});

test("normalizes application errors and SonarCloud findings", () => {
  const app = parseIngestPayload("application", { service: "payments", message: "DB timeout after 30s", level: "error", errorType: "TimeoutError", count: 12 }, NOW);
  assert.equal(app.ok, true);
  if (app.ok) {
    assert.equal(app.signals[0]!.severity, "high");
    assert.equal(app.signals[0]!.metrics[0]!.value, 12);
  }
  const sonar = parseIngestPayload("sonarcloud", { project: "nightwatch", issues: [{ key: "AX1", rule: "typescript:S1764", message: "Identical sub-expressions", severity: "MAJOR" }] }, NOW);
  assert.equal(sonar.ok, true);
  if (sonar.ok) {
    assert.equal(sonar.signals[0]!.category, "code-quality");
    assert.equal(sonar.signals[0]!.severity, "warning");
    assert.match(sonar.signals[0]!.description, /not a production outage/);
  }
});

test("rejects invalid payloads with specific errors", () => {
  assert.deepEqual(parseIngestPayload("nagios", {}, NOW).ok, false);
  const noAlerts = parseIngestPayload("prometheus", { alerts: [] }, NOW);
  assert.equal(noAlerts.ok, false);
  const noService = parseIngestPayload("prometheus", { alerts: [{ labels: { alertname: "X" } }] }, NOW);
  assert.equal(noService.ok, false);
  if (!noService.ok) assert.match(noService.errors[0]!, /service/);
  const badLevel = parseIngestPayload("application", { service: "a", message: "m", level: "trace" }, NOW);
  assert.equal(badLevel.ok, false);
  assert.equal(parseIngestPayload("demo", { alerts: [] }, NOW).ok, false);
  assert.equal(parseIngestPayload("grafana", "not an object", NOW).ok, false);
});

test("maps severity aliases", () => {
  assert.equal(normalizeSeverity("P1"), "critical");
  assert.equal(normalizeSeverity("major"), "high");
  assert.equal(normalizeSeverity("warn"), "warning");
  assert.equal(normalizeSeverity("low"), "info");
  assert.equal(normalizeSeverity("???"), "warning");
});

test("fingerprints ignore alert key case but separate services and environments", () => {
  const base = { serviceName: "Checkout API", alertKey: "HighLatency", category: "latency" as const, environment: "production" };
  assert.equal(fingerprintFor(base), fingerprintFor({ ...base, alertKey: "highlatency" }));
  assert.notEqual(fingerprintFor(base), fingerprintFor({ ...base, serviceName: "search" }));
  assert.notEqual(fingerprintFor(base), fingerprintFor({ ...base, environment: "staging" }));
});

test("raw payloads are redacted before storage", () => {
  const previous = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = "sk-canary-value-123456";
  try {
    const stored = JSON.stringify(sanitizePayload({ note: "key sk-canary-value-123456", header: "Authorization: Bearer abc.def" }));
    assert.equal(stored.includes("sk-canary-value-123456"), false);
    assert.equal(stored.includes("abc.def"), false);
  } finally {
    if (previous === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = previous;
  }
});

/* ---------- Dedupe and persistence ---------- */

test("deduplicates repeated alerts, escalates severity, and resolves from the source", async () => {
  await withStore(async (store) => {
    const first = await ingest(store, "prometheus", promAlert(), NOW);
    assert.equal(first.ok && first.outcome.results[0]!.action, "created");
    const second = await ingest(store, "prometheus", promAlert({}, { severity: "critical" }), NOW);
    assert.equal(second.ok && second.outcome.results[0]!.action, "deduplicated");
    assert.equal(store.read().incidents.length, 1);
    const incident = store.read().incidents[0]!;
    assert.equal(incident.occurrenceCount, 2);
    assert.equal(incident.severity, "critical");
    assert.ok(store.read().activity.some((event) => event.category === "severity"));

    const resolved = await ingest(store, "prometheus", promAlert({ status: "resolved", endsAt: "2026-12-18T02:58:00Z" }), NOW);
    assert.equal(resolved.ok && resolved.outcome.results[0]!.action, "resolved_by_source");
    const after = store.read().incidents[0]!;
    assert.equal(after.status, "resolved");
    assert.equal(after.resolution?.by, "source");
    assert.match(after.resolution!.note, /performed no remediation/);

    await ingest(store, "prometheus", promAlert(), NOW);
    assert.equal(store.read().incidents.length, 2, "a new firing after resolution opens a new incident");
  });
});

test("invalid ingestion is recorded as a failure and creates no incident", async () => {
  await withStore(async (store) => {
    const result = await ingest(store, "prometheus", { alerts: "nope" }, NOW);
    assert.equal(result.ok, false);
    assert.equal(store.read().incidents.length, 0);
    assert.equal(store.read().ingestionFailures.length, 1);
    assert.ok(store.read().activity.some((event) => event.category === "failure"));
  });
});

test("store persists atomically and reloads", async () => {
  await withStore(async (store, dir) => {
    await ingest(store, "application", { service: "payments", message: "boom", level: "fatal" }, NOW);
    const reloaded = new NightWatchStore(store.path);
    assert.equal(reloaded.read().incidents.length, 1);
    assert.equal(reloaded.read().incidents[0]!.id, "INC-0001");
    const files = await readdir(dir);
    assert.deepEqual(files, ["store.json"], "no temp files are left behind");
    assert.equal((await stat(store.path)).mode & 0o777, 0o600);
  });
});

test("concurrent mutations are serialized", async () => {
  await withStore(async (store) => {
    await Promise.all(
      Array.from({ length: 10 }, (_, index) =>
        ingest(store, "application", { service: `svc-${index}`, message: "error", level: "error" }, NOW),
      ),
    );
    const ids = store.read().incidents.map((incident) => incident.id).sort();
    assert.equal(new Set(ids).size, 10);
    assert.equal(ids.at(-1), "INC-0010");
  });
});

/* ---------- Status transitions ---------- */

test("enforces status transitions and records them", async () => {
  await withStore(async (store) => {
    await ingest(store, "prometheus", promAlert(), NOW);
    const ack = await updateIncident(store, "INC-0001", { status: "acknowledged" }, NOW);
    assert.equal(ack.ok, true);
    const resolved = await updateIncident(store, "INC-0001", { status: "resolved", resolutionNote: "Scaled pool" }, NOW);
    assert.equal(resolved.ok && resolved.incident.resolution?.note, "Scaled pool");
    assert.equal(resolved.ok && resolved.incident.resolution?.by, "operator");
    const invalid = await updateIncident(store, "INC-0001", { status: "investigating" }, NOW);
    assert.deepEqual(invalid.ok ? null : invalid.status, 409);
    const reopened = await updateIncident(store, "INC-0001", { status: "open" }, NOW);
    assert.equal(reopened.ok && reopened.incident.resolution, null);
    const bad = await updateIncident(store, "INC-0001", { status: "closed" }, NOW);
    assert.equal(bad.ok ? null : bad.status, 400);
    const missing = await updateIncident(store, "INC-9999", { status: "open" }, NOW);
    assert.equal(missing.ok ? null : missing.status, 404);
    const statusEvents = store.read().activity.filter((event) => event.category === "status");
    assert.equal(statusEvents.length, 3);
  });
});

/* ---------- Dashboard, services, activity ---------- */

test("dashboard counts come only from stored data", async () => {
  await withStore(async (store) => {
    const empty = dashboard(store.read());
    assert.equal(empty.metrics.activeIncidents, 0);
    assert.equal(empty.metrics.alertsReceived, 0);
    assert.equal(empty.monitoring, null);

    await ingest(store, "prometheus", promAlert({}, { severity: "critical" }));
    await ingest(store, "application", { service: "payments", message: "boom", level: "warn" });
    const dash = dashboard(store.read());
    assert.equal(dash.metrics.activeIncidents, 2);
    assert.equal(dash.metrics.criticalIncidents, 1);
    assert.equal(dash.metrics.servicesMonitored, 2);
    assert.equal(dash.metrics.alertsReceived, 2);
    assert.equal(dash.alertsByHour.reduce((sum, bucket) => sum + bucket.count, 0), 2);
    const services = listServices(store.read());
    assert.equal(services.find((service) => service.id === "checkout-api")!.health, "critical");
    assert.equal(services.find((service) => service.id === "payments")!.availability, null, "availability is never invented");
  });
});

test("code-quality services are not reported as outages", async () => {
  await withStore(async (store) => {
    await ingest(store, "sonarcloud", { project: "repo", issues: [{ key: "K", rule: "r", message: "m", severity: "BLOCKER" }] }, NOW);
    const [service] = listServices(store.read());
    assert.equal(service!.health, "code-quality");
  });
});

test("incident filters, sorting, detail, and activity filters", async () => {
  await withStore(async (store) => {
    await ingest(store, "prometheus", promAlert({}, { severity: "info" }), "2026-12-18T01:00:00.000Z");
    await ingest(store, "application", { service: "payments", message: "panic", level: "fatal" }, "2026-12-18T02:00:00.000Z");
    assert.deepEqual(listIncidents(store.read(), { sort: "severity" }).map((incident) => incident.severity), ["critical", "info"]);
    assert.equal(listIncidents(store.read(), { q: "payments" }).length, 1);
    assert.equal(listIncidents(store.read(), { source: "prometheus" }).length, 1);
    assert.equal(listIncidents(store.read(), { status: "resolved" }).length, 0);
    const detail = incidentDetail(store.read(), "INC-0001")!;
    assert.deepEqual(detail.allowedTransitions, ["acknowledged", "investigating", "resolved"]);
    assert.equal(detail.rawEvents.length, 1);
    assert.ok(detail.timeline.length >= 2);
    assert.equal(incidentDetail(store.read(), "INC-404"), null);
    assert.ok(listActivity(store.read(), { incident: "INC-0002" }).every((event) => event.incidentId === "INC-0002"));
    assert.ok(listActivity(store.read(), { category: "incident" }).every((event) => event.category === "incident"));
    assert.equal(listActivity(store.read(), { since: "2026-12-18T01:30:00.000Z" }).length, 2);
  });
});

/* ---------- Demo ---------- */

test("demo generator labels data and reset needs confirmation", async () => {
  await withStore(async (store, dir) => {
    await ingest(store, "application", { service: "real", message: "boom", level: "error" }, NOW);
    const single = await generateDemoIncident(store, { template: "http-500-rate", service: "checkout-api", now: NOW });
    assert.equal(single.results[0]!.action, "created");
    await generateDemoScenario(store, NOW);
    const demo = store.read().incidents.filter((incident) => incident.isDemo);
    assert.ok(demo.length >= 4);
    assert.ok(demo.every((incident) => incident.description.startsWith("DEMO DATA")));
    assert.ok(store.read().activity.filter((event) => event.isDemo).every((event) => event.message.startsWith("[DEMO]")));
    await assert.rejects(generateDemoIncident(store, { template: "nope" }), /Unknown demo template/);
    assert.ok(store.read().evidence.length > 0);
    assert.ok(store.read().evidence.every((item) => item.isDemo && item.provenance === "demo-fixture" && item.summary.startsWith("DEMO")));
    await assert.rejects(resetDemoData(store, "yes", NOW, { demoTargetRoot: dir }), /RESET DEMO DATA/);
    const reset = await resetDemoData(store, DEMO_RESET_CONFIRMATION, NOW, { demoTargetRoot: dir });
    assert.equal(reset.removedIncidents, demo.length);
    assert.equal(store.read().evidence.length, 0);
    assert.equal(store.read().incidents.length, 1);
    assert.equal(store.read().incidents[0]!.service, "real");
    assert.equal(store.read().services.some((service) => service.isDemo), false);
  });
});

/* ---------- Reports ---------- */

test("morning report is grounded in recorded data and escapes content", async () => {
  await withStore(async (store) => {
    const emptyReport = buildMorningReport(store.read(), { now: NOW, windowHours: 12, id: "RPT-TEST" });
    assert.equal(emptyReport.summary.uniqueIncidents, 0);
    assert.match(emptyReport.markdown, /No incidents were detected/);
    assert.match(emptyReport.markdown, /No monitoring session has been recorded/);
    assert.equal(emptyReport.summary.failedCycles, null);

    await ingest(store, "application", { service: "payments", message: "| injected # <script>alert(1)</script>", level: "fatal" }, NOW);
    await generateDemoIncident(store, { template: "high-cpu", service: "search-api", now: NOW });
    const report = await generateMorningReport(store, { now: NOW, windowHours: 12 });
    assert.equal(report.id, "RPT-0001");
    assert.equal(report.summary.uniqueIncidents, 2);
    assert.equal(report.summary.criticalOrHigh, 1);
    assert.equal(report.summary.demoIncidents, 1);
    assert.match(report.markdown, /DEMO DATA/);
    assert.match(report.markdown, /not confirmed root causes/);
    assert.equal(report.markdown.includes("<script>"), false);
    assert.match(report.markdown, /\\\| injected \\# \\<script\\>/);
    assert.doesNotMatch(report.markdown, /uptime: \d|MTTR: \d/i);
    assert.equal(store.read().reports.length, 1);
  });
});

/* ---------- Investigations ---------- */

test("investigation without agent runs is rule-based correlation only and never claims a root cause", async () => {
  await withStore(async (store) => {
    await generateDemoScenario(store, NOW);
    const result = await startIncidentInvestigation(store, "INC-0001", { enabled: false, now: () => NOW });
    assert.equal(result.ok, true);
    if (!result.ok) return;
    await result.done;
    const record = store.read().investigations[0]!;
    assert.equal(record.status, "completed");
    assert.equal(record.hypothesis, null);
    assert.equal(record.omega.state, "disabled");
    assert.equal(record.tirion.state, "disabled");
    assert.equal(record.omegaAnalysis, null);
    assert.equal(record.tirionAnalysis, null);
    assert.equal(record.correlation?.method, "rule-based");
    assert.deepEqual(record.correlation?.relatedIncidentIds, record.correlatedIncidentIds);
    assert.equal(record.safety.applyAuthorized, false);
    assert.ok(record.correlatedIncidentIds.length >= 1);
    assert.equal(store.read().incidents[0]!.status, "investigating");
    assert.equal(store.read().incidents[0]!.investigationStatus, "completed");
  });
});

function stubOmegaResult(overrides: Partial<OmegaInvestigationResult> = {}): OmegaInvestigationResult {
  return {
    analysis: {
      runId: "run_test",
      traceId: "trace_test",
      model: "scripted:test",
      summary: "DEMO: orders-db pool saturation follows a checkout-api deployment.",
      hypotheses: [{ statement: "Pool may be undersized", confidence: "medium", evidenceIds: ["INC-0001"] }],
      recommendations: [{ action: "Raise pool limit after review", requiresHumanApproval: true }],
      validationSteps: ["Load test"],
      toolsCalled: ["get_incident_context", "get_service_metrics"],
      evidenceIds: ["INC-0001"],
      codeInvestigation: { requested: false, reason: "No deployment evidence for this service." },
      evidencePath: null,
    },
    tirion: null,
    unavailableEvidence: [{ kind: "deployments", reason: "No deployment events are recorded for orders-db." }],
    ...overrides,
  };
}

test("investigation with an injected Omega investigator records model-generated findings separately from correlation", async () => {
  await withStore(async (store) => {
    await generateDemoIncident(store, { template: "db-connection-saturation", service: "orders-db", now: NOW });
    let calledWith = "";
    let release!: () => void;
    const gate = new Promise<void>((resolveGate) => (release = resolveGate));
    const investigator: InvestigationRunner = async (_store, incidentId) => {
      calledWith = incidentId;
      await gate;
      return stubOmegaResult();
    };
    const started = await startIncidentInvestigation(store, "INC-0001", { enabled: true, investigator, now: () => NOW });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    assert.equal(started.investigation.status, "running");
    assert.equal(started.investigation.omega.state, "running");
    assert.equal(started.investigation.tirion.state, "not_started");
    const duplicate = await startIncidentInvestigation(store, "INC-0001", { enabled: true, investigator, now: () => NOW });
    assert.equal(duplicate.ok ? null : duplicate.status, 409);
    release();
    await started.done;
    const record = store.read().investigations[0]!;
    assert.equal(calledWith, "INC-0001");
    assert.equal(record.status, "completed");
    assert.equal(record.correlation?.method, "rule-based");
    assert.equal(record.omegaAnalysis?.runId, "run_test");
    assert.equal(record.hypothesis, "Pool may be undersized");
    assert.equal(record.confidence, "medium");
    assert.equal(record.omega.state, "completed");
    assert.equal(record.tirion.state, "not_applicable");
    assert.match(record.tirion.detail, /did not request code-level analysis/);
    assert.equal(record.tirionAnalysis, null);
    assert.deepEqual(record.unavailableEvidence, [{ kind: "deployments", reason: "No deployment events are recorded for orders-db." }]);
    assert.ok(record.unverifiedAssumptions.some((text) => /model-generated and have not been confirmed/.test(text)));
    assert.ok(record.unverifiedAssumptions.some((text) => /demo fixture data/.test(text)));
  });
});

test("failed Omega investigations are recorded as failures and keep the Tirion outcome", async () => {
  await withStore(async (store) => {
    await generateDemoIncident(store, { template: "high-cpu", service: "search-api", now: NOW });
    const tirion: TirionAnalysis = {
      status: "failed",
      question: "q",
      target: { service: "checkout-api", repository: "demo://checkout-api", revision: "e".repeat(40), provenance: "demo-fixture", isDemo: true },
      sessionId: null,
      runId: null,
      evidencePath: null,
      proposedFix: null,
      relevantFiles: [],
      reasoning: null,
      validationSteps: [],
      error: "Tirion result failed validation",
    };
    const started = await startIncidentInvestigation(store, "INC-0001", {
      enabled: true,
      investigator: async () => {
        throw new OmegaInvestigationError("Omega findings failed validation: cites unknown evidence", tirion, []);
      },
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    await started.done;
    const record = store.read().investigations[0]!;
    assert.equal(record.status, "failed");
    assert.match(record.error!, /failed validation/);
    assert.equal(record.omega.state, "failed");
    assert.equal(record.tirion.state, "failed");
    assert.equal(record.tirionAnalysis?.error, "Tirion result failed validation");
    assert.equal(record.hypothesis, null);
    assert.equal(store.read().incidents[0]!.investigationStatus, "failed");
    const missing = await startIncidentInvestigation(store, "INC-404", { enabled: false });
    assert.equal(missing.ok ? null : missing.status, 404);
  });
});

test("imports CLI investigation evidence idempotently with basenames only", async () => {
  await withStore(async (store, dir) => {
    const runs = join(dir, "runs");
    await mkdir(runs);
    const completed = {
      event: "investigation.completed",
      status: "completed",
      startedAt: "2026-12-18T02:35:40.033Z",
      endedAt: "2026-12-18T02:40:00.000Z",
      monitorRunId: "run_1",
      requestedContext: { scope: "pullRequest", pullRequest: "1" },
      qualityGate: { qualityGate: "OK" },
      issueTotal: 1,
      analyzedRevision: "abc123",
      selectedFinding: { key: "AX1", rule: "typescript:S1764", severity: "MAJOR", type: "BUG", message: "Identical expressions", component: "proj:sonar-tools.ts", line: 10 },
      tirion: { sessionId: "sess_1", evidencePath: join(resolve("."), "runs", "x-tirion-plan.jsonl") },
      investigation: { proposedFix: "Remove duplicate operand", relevantFiles: ["sonar-tools.ts"], reasoning: "Both operands are identical", validationSteps: ["npm test"] },
      reportPath: join(resolve("."), "runs", "x-report.md"),
      checkoutUnchanged: true,
    };
    await writeFile(join(runs, "2026-12-18T02-35-40-033Z-investigation.jsonl"), `${JSON.stringify({ event: "investigation.started" })}\n${JSON.stringify(completed)}\n`);
    await writeFile(join(runs, "2026-12-18T02-31-01-367Z-investigation-failed.jsonl"), `${JSON.stringify({ event: "investigation.failed", reason: `failed in ${resolve(".")}/runs`, startedAt: NOW })}\n`);
    await writeFile(join(runs, "latest-investigation.jsonl"), "{}\n");

    assert.deepEqual(await importRunEvidence(store, runs, NOW), { imported: 2 });
    assert.deepEqual(await importRunEvidence(store, runs, NOW), { imported: 0 });
    const investigations = store.read().investigations;
    const ok = investigations.find((entry) => entry.status === "completed")!;
    assert.equal(ok.tirion.sessionId, "sess_1");
    assert.equal(ok.hypothesis, "Both operands are identical");
    assert.ok(ok.supportingEvidence.every((text) => !text.includes(resolve("."))));
    const failed = investigations.find((entry) => entry.status === "failed")!;
    assert.equal(failed.error!.includes(resolve(".")), false);
    const incident = store.read().incidents[0]!;
    assert.equal(incident.category, "code-quality");
    assert.equal(incident.source, "sonarcloud");
    assert.deepEqual(incident.investigationIds, [ok.id]);
    assert.equal(store.read().incidents.length, 1, "re-import does not duplicate incidents");
  });
});

/* ---------- Monitoring ---------- */

function clock(start: string) {
  let current = Date.parse(start);
  return {
    now: () => new Date(current).toISOString(),
    advance: (minutes: number) => {
      current += minutes * 60_000;
    },
  };
}

test("monitoring runs each cycle once, retries failures, and completes", async () => {
  await withStore(async (store) => {
    const time = clock(NOW);
    const ran: number[] = [];
    let failNext = false;
    const runner: CycleRunner = async (cycle) => {
      ran.push(cycle.index);
      if (failNext) {
        failNext = false;
        throw new Error("SonarCloud unavailable");
      }
      return { summary: "Quality gate OK; 0 issues", runId: `run_${cycle.index}` };
    };
    const controller = new MonitoringController(store, { runner, now: time.now, tickMs: 3_600_000 });
    try {
      const started = await controller.start({ durationMinutes: 120, intervalMinutes: 30 });
      assert.equal(started.ok, true);
      await controller.tick();
      await controller.tick();
      assert.deepEqual(ran, [0], "a completed cycle is not rerun");
      assert.equal((await controller.start()).ok, false, "only one session at a time");

      time.advance(30);
      failNext = true;
      await controller.tick();
      assert.equal(store.read().monitoring!.cycles[1]!.status, "failed");
      await controller.tick();
      assert.equal(store.read().monitoring!.cycles[1]!.status, "succeeded");
      assert.equal(store.read().monitoring!.cycles[1]!.attempts, 2);
      assert.deepEqual(ran, [0, 1, 1]);

      time.advance(60);
      await controller.tick();
      assert.equal(store.read().monitoring!.cycles[2]!.status, "skipped", "missed cycles are skipped, not replayed");
      assert.equal(store.read().monitoring!.cycles[3]!.status, "succeeded");

      time.advance(30);
      await controller.tick();
      assert.equal(store.read().monitoring!.status, "completed");
      assert.deepEqual(ran, [0, 1, 1, 3]);
    } finally {
      controller.dispose();
    }
  });
});

test("concurrent ticks share one in-flight cycle", async () => {
  await withStore(async (store) => {
    const time = clock(NOW);
    let calls = 0;
    const controller = new MonitoringController(store, {
      runner: async () => {
        calls += 1;
        await new Promise((resolveDelay) => setTimeout(resolveDelay, 20));
        return { summary: "ok", runId: null };
      },
      now: time.now,
      tickMs: 3_600_000,
    });
    try {
      await controller.start({ durationMinutes: 60, intervalMinutes: 30 });
      await Promise.all([controller.tick(), controller.tick(), controller.tick()]);
      assert.equal(calls, 1);
    } finally {
      controller.dispose();
    }
  });
});

test("restart interrupts a running session and resume retries the current cycle", async () => {
  await withStore(async (store) => {
    const time = clock(NOW);
    const ran: number[] = [];
    const first = new MonitoringController(store, {
      runner: async (cycle) => {
        ran.push(cycle.index);
        return { summary: "ok", runId: null };
      },
      now: time.now,
      tickMs: 3_600_000,
    });
    await first.start({ durationMinutes: 360, intervalMinutes: 30 });
    await first.tick();
    first.dispose();
    time.advance(30);
    await store.mutate((data) => {
      data.monitoring!.cycles[1]!.status = "running";
      data.monitoring!.cycles[1]!.attempts = 1;
    });

    const reloaded = new NightWatchStore(store.path);
    const second = new MonitoringController(reloaded, {
      runner: async (cycle) => {
        ran.push(cycle.index);
        return { summary: "ok", runId: null };
      },
      now: time.now,
      tickMs: 3_600_000,
    });
    try {
      await second.init();
      assert.equal(reloaded.read().monitoring!.status, "interrupted");
      assert.equal(reloaded.read().monitoring!.cycles[1]!.status, "interrupted");
      await second.tick();
      assert.deepEqual(ran, [0], "an interrupted session does not run until resumed");
      const resumed = await second.resume();
      assert.equal(resumed.ok, true);
      await second.tick();
      assert.equal(reloaded.read().monitoring!.cycles[0]!.attempts, 1, "completed cycle is untouched");
      assert.equal(reloaded.read().monitoring!.cycles[1]!.status, "succeeded");
      assert.deepEqual(ran, [0, 1]);
      assert.equal(reloaded.read().monitoring!.cycles.length, 12);
    } finally {
      second.dispose();
    }
  });
});

test("monitoring refuses to start when live runs are disabled and validates input", async () => {
  await withStore(async (store) => {
    const disabled = new MonitoringController(store, { liveEnabled: false });
    const refused = await disabled.start();
    assert.equal(refused.ok ? null : refused.status, 403);
    const enabled = new MonitoringController(store, { runner: async () => ({ summary: "ok", runId: null }), tickMs: 3_600_000 });
    const bad = await enabled.start({ durationMinutes: 10_000 });
    assert.equal(bad.ok ? null : bad.status, 400);
    assert.equal((await enabled.stop()).ok, false);
    enabled.dispose();
  });
});

test("category inference recognizes camelCase error-rate alerts and 5xx descriptions", () => {
  assert.equal(inferCategory("E2EHighErrorRate", "E2E synthetic: 5xx rate above 5%", "Synthetic test alert"), "errors");
  assert.equal(inferCategory("HighErrorRate"), "errors");
  assert.equal(inferCategory("checkout", "5xx rate above 5%"), "errors");
  assert.equal(inferCategory("api_error_ratio_high"), "errors");
  assert.equal(inferCategory("HighLatency", "p99 above 2s"), "latency");
  assert.equal(inferCategory("HostOutOfMemory"), "resource");
  assert.equal(inferCategory("Synthetic test alert"), "other");
  const parsed = parseIngestPayload("prometheus", promAlert({ annotations: { summary: "E2E synthetic: 5xx rate above 5%" } }, { alertname: "E2EHighErrorRate" }), NOW);
  assert.equal(parsed.ok && parsed.signals[0]!.category, "errors");
});

test("SonarCloud settings separate historical imported evidence from current connection status", async () => {
  await withStore(async (store, dir) => {
    const runsDir = join(dir, "runs");
    await mkdir(runsDir);
    const completed = {
      event: "investigation.completed",
      status: "completed",
      startedAt: "2026-12-18T02:35:40.033Z",
      endedAt: "2026-12-18T02:40:00.000Z",
      monitorRunId: "run_1",
      requestedContext: { scope: "pullRequest", pullRequest: "1" },
      selectedFinding: { key: "AX1", rule: "typescript:S1764", severity: "MAJOR", type: "BUG", message: "Identical expressions", component: "proj:sonar-tools.ts", line: 10 },
    };
    await writeFile(join(runsDir, "2026-12-18T02-35-40-033Z-investigation.jsonl"), `${JSON.stringify(completed)}\n`);
    assert.deepEqual(await importRunEvidence(store, runsDir, NOW), { imported: 1 });
    assert.equal(store.read().rawEvents.filter((event) => event.source === "sonarcloud").length, 1);

    const sonar = (env: NodeJS.ProcessEnv) => integrationStatus(store.read(), env).integrations.find((entry) => entry.id === "sonarcloud")!;
    const withoutToken = sonar({ PATH: "" });
    assert.equal(withoutToken.state, "not_configured");
    assert.equal(withoutToken.lastResult, null, "imported history is not an ingestion result");
    assert.equal(withoutToken.lastActivityAt, null, "imported history is not live activity");
    assert.equal(withoutToken.historicalEvidenceAt, "2026-12-18T02:40:00.000Z", "uses the CLI run time, not the import time");
    assert.match(withoutToken.detail, /historical CLI run evidence and do not indicate a current connection/);
    assert.equal(sonar({ PATH: "", SONAR_TOKEN: "sonar-canary-secret" }).state, "configured");

    // A live SonarCloud webhook is reported separately from history.
    await ingest(store, "sonarcloud", { project: "repo", issues: [{ key: "K2", rule: "r", message: "m", severity: "MAJOR" }] }, "2026-12-18T03:05:00.000Z");
    const live = sonar({ PATH: "" });
    assert.equal(live.lastResult?.status, "accepted");
    assert.equal(live.lastActivityAt, "2026-12-18T03:05:00.000Z");
  });
});

/* ---------- Integrations ---------- */

test("integration status reports presence without values", async () => {
  await withStore(async (store) => {
    const env = { SONAR_TOKEN: "sonar-canary-secret", GEMINI_API_KEY: "gemini-canary-secret", PATH: "" };
    const status = integrationStatus(store.read(), env);
    const serialized = JSON.stringify(status);
    assert.equal(serialized.includes("sonar-canary-secret"), false);
    assert.equal(serialized.includes("gemini-canary-secret"), false);
    assert.equal(status.integrations.find((entry) => entry.id === "sonarcloud")!.state, "configured");
    assert.equal(status.integrations.find((entry) => entry.id === "prometheus")!.state, "not_configured");
    assert.equal(status.integrations.find((entry) => entry.id === "tirion")!.state, "not_configured");
    assert.equal(status.investigationsEnabled, false);
    assert.equal(status.liveMonitoringEnabled, false);
    assert.equal(status.legacyAgentRunsFlagIgnored, false);
    assert.equal(status.ingestAuth.state, "not_configured");
    assert.equal(status.ingestTokenRequired, true);
    assert.equal(status.ingestEnabled, false);

    // Valid token moves source to "configured" (never "receiving" until an alert actually arrives).
    const configured = integrationStatus(store.read(), { PATH: "", NIGHTWATCH_INGEST_TOKEN: "valid-token-12345678" });
    assert.equal(configured.ingestAuth.state, "valid");
    assert.equal(configured.integrations.find((entry) => entry.id === "prometheus")!.state, "configured");
    assert.equal(JSON.stringify(configured).includes("valid-token-12345678"), false);

    // Invalid token configurations fail closed and never echo the token.
    assert.equal(validateIngestTokenConfig({ NIGHTWATCH_INGEST_TOKEN: "tiny-tok" }).state, "invalid");
    assert.equal(validateIngestTokenConfig({ NIGHTWATCH_INGEST_TOKEN: "has spaces in token 1234" }).state, "invalid");
    assert.equal(validateIngestTokenConfig({ NIGHTWATCH_INGEST_TOKEN: "tiny-tok" }).detail.includes("tiny-tok"), false);

    // Rejected ingestion records lastResult as rejected without claiming "receiving".
    await ingest(store, "prometheus", { alerts: [] }, "2026-12-18T03:01:00.000Z");
    const afterReject = integrationStatus(store.read(), { PATH: "", NIGHTWATCH_INGEST_TOKEN: "valid-token-12345678" });
    const promReject = afterReject.integrations.find((entry) => entry.id === "prometheus")!;
    assert.equal(promReject.state, "configured");
    assert.equal(promReject.lastResult?.status, "rejected");

    // Accepted non-demo alert moves source to "receiving" with lastActivityAt and accepted lastResult.
    await ingest(store, "prometheus", promAlert(), "2026-12-18T03:02:00.000Z");
    const afterAccept = integrationStatus(store.read(), { PATH: "", NIGHTWATCH_INGEST_TOKEN: "valid-token-12345678" });
    const promAccept = afterAccept.integrations.find((entry) => entry.id === "prometheus")!;
    assert.equal(promAccept.state, "receiving");
    assert.equal(promAccept.lastActivityAt, "2026-12-18T03:02:00.000Z");
    assert.equal(promAccept.lastResult?.status, "accepted");
  });
});

/* ---------- API ---------- */

test("investigations and live monitoring are independent flags, both off by default; the retired combined flag enables nothing", async () => {
  const both = { NIGHTWATCH_ENABLE_INVESTIGATIONS: "1", NIGHTWATCH_ENABLE_LIVE_MONITORING: "1" };
  assert.deepEqual([investigationsEnabled({}), liveMonitoringEnabled({})], [false, false]);
  assert.deepEqual([investigationsEnabled({ [INVESTIGATIONS_FLAG]: "1" }), liveMonitoringEnabled({ [INVESTIGATIONS_FLAG]: "1" })], [true, false]);
  assert.deepEqual([investigationsEnabled({ [LIVE_MONITORING_FLAG]: "1" }), liveMonitoringEnabled({ [LIVE_MONITORING_FLAG]: "1" })], [false, true]);
  assert.deepEqual([investigationsEnabled(both), liveMonitoringEnabled(both)], [true, true]);
  assert.deepEqual([investigationsEnabled({ [LEGACY_AGENT_RUNS_FLAG]: "1" }), liveMonitoringEnabled({ [LEGACY_AGENT_RUNS_FLAG]: "1" })], [false, false]);
  assert.deepEqual([investigationsEnabled({ [INVESTIGATIONS_FLAG]: "true" }), liveMonitoringEnabled({ [LIVE_MONITORING_FLAG]: "yes" })], [false, false]);

  await withStore(async (store) => {
    const defaults = integrationStatus(store.read(), { PATH: "" });
    assert.deepEqual([defaults.investigationsEnabled, defaults.liveMonitoringEnabled, defaults.legacyAgentRunsFlagIgnored], [false, false, false]);
    assert.equal(defaults.integrations.find((entry) => entry.id === "omega")!.state, "disabled");

    const investigationsOnly = integrationStatus(store.read(), { PATH: "", [INVESTIGATIONS_FLAG]: "1" });
    assert.deepEqual([investigationsOnly.investigationsEnabled, investigationsOnly.liveMonitoringEnabled], [true, false]);
    assert.equal(investigationsOnly.integrations.find((entry) => entry.id === "omega")!.state, "configured");
    assert.match(investigationsOnly.integrations.find((entry) => entry.id === "sonarcloud")!.detail, /Live monitoring sessions are disabled/);

    const monitoringOnly = integrationStatus(store.read(), { PATH: "", [LIVE_MONITORING_FLAG]: "1" });
    assert.deepEqual([monitoringOnly.investigationsEnabled, monitoringOnly.liveMonitoringEnabled], [false, true]);
    assert.equal(monitoringOnly.integrations.find((entry) => entry.id === "omega")!.state, "disabled");

    const legacy = integrationStatus(store.read(), { PATH: "", [LEGACY_AGENT_RUNS_FLAG]: "1" });
    assert.deepEqual([legacy.investigationsEnabled, legacy.liveMonitoringEnabled, legacy.legacyAgentRunsFlagIgnored], [false, false, true]);
  });
});

test("API: enabling investigations from the environment does not enable live monitoring, and vice versa", async () => {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-flags-test-"));
  const investigatorCalls: string[] = [];
  const investigator: InvestigationRunner = async (_store, incidentId) => {
    investigatorCalls.push(incidentId);
    return stubOmegaResult();
  };
  try {
    const investigationsApp = await startNightWatch({
      port: 0,
      storePath: join(dir, "investigations-store.json"),
      runsDir: join(dir, "runs"),
      env: { PATH: "", [INVESTIGATIONS_FLAG]: "1", [LEGACY_AGENT_RUNS_FLAG]: "1" },
      importRuns: false,
      investigator,
    });
    try {
      const base = `http://127.0.0.1:${investigationsApp.port}`;
      const health = await (await fetch(`${base}/api/health`)).json();
      assert.deepEqual([health.investigationsEnabled, health.liveMonitoringEnabled], [true, false]);
      const status = await (await fetch(`${base}/api/integrations`)).json();
      assert.deepEqual([status.investigationsEnabled, status.liveMonitoringEnabled, status.legacyAgentRunsFlagIgnored], [true, false, true]);
      const monitor = await fetch(`${base}/api/monitoring/start`, { method: "POST", headers: WRITE, body: "{}" });
      assert.equal(monitor.status, 403);
      assert.match((await monitor.json()).error, /NIGHTWATCH_ENABLE_LIVE_MONITORING=1/);
      assert.equal(investigationsApp.store.read().monitoring, null);

      const created = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: WRITE, body: JSON.stringify({ template: "http-500-rate" }) });
      const incidentId = (await created.json()).results[0].incidentId as string;
      const started = await fetch(`${base}/api/incidents/${incidentId}/investigate`, { method: "POST", headers: WRITE, body: "{}" });
      assert.equal(started.status, 202);
      const investigation = (await started.json()).investigation;
      assert.equal(investigation.omega.state, "running");
      for (let attempt = 0; attempt < 100 && investigationsApp.store.read().investigations[0]!.status === "running"; attempt += 1) {
        await new Promise((resolveWait) => setTimeout(resolveWait, 10));
      }
      assert.equal(investigationsApp.store.read().investigations[0]!.status, "completed");
      assert.deepEqual(investigatorCalls, [incidentId]);
    } finally {
      await investigationsApp.close();
    }

    const monitoringApp = await startNightWatch({
      port: 0,
      storePath: join(dir, "monitoring-store.json"),
      runsDir: join(dir, "runs"),
      env: { PATH: "", [LIVE_MONITORING_FLAG]: "1" },
      importRuns: false,
      investigator,
    });
    try {
      const base = `http://127.0.0.1:${monitoringApp.port}`;
      const health = await (await fetch(`${base}/api/health`)).json();
      assert.deepEqual([health.investigationsEnabled, health.liveMonitoringEnabled], [false, true]);
      const created = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: WRITE, body: JSON.stringify({ template: "http-500-rate" }) });
      const incidentId = (await created.json()).results[0].incidentId as string;
      const started = await fetch(`${base}/api/incidents/${incidentId}/investigate`, { method: "POST", headers: WRITE, body: "{}" });
      assert.equal(started.status, 202);
      const investigation = (await started.json()).investigation;
      assert.equal(investigation.status, "completed");
      assert.equal(investigation.omega.state, "disabled");
      assert.match(investigation.omega.detail, /NIGHTWATCH_ENABLE_INVESTIGATIONS=1/);
      assert.equal(investigation.tirion.state, "disabled");
      assert.deepEqual(investigatorCalls, [investigatorCalls[0]], "no agent investigation ran with only live monitoring enabled");
    } finally {
      await monitoringApp.close();
    }
    assert.deepEqual(await readdir(dir).then((names) => names.filter((name) => name === "runs")), [], "the stub investigator wrote no run artifacts");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

async function withServer(
  fn: (base: string, port: number) => Promise<void>,
  env: NodeJS.ProcessEnv = { PATH: "" },
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-api-test-"));
  const app = await startNightWatch({ port: 0, storePath: join(dir, "store.json"), env, importRuns: false, investigations: false, liveMonitoring: false });
  try {
    await fn(`http://127.0.0.1:${app.port}`, app.port);
  } finally {
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const WRITE = { "Content-Type": "application/json", "X-NightWatch-Client": "web" };
const INGEST_TOKEN = "ingest-auth-canary-token-0001";
const INGEST_ENV = { PATH: "", NIGHTWATCH_INGEST_TOKEN: INGEST_TOKEN };
const INGEST = { "Content-Type": "application/json", Authorization: `Bearer ${INGEST_TOKEN}` };

test("API: demo incident flows through dashboard, list, detail, and status update", async () => {
  await withServer(async (base) => {
    assert.equal((await (await fetch(`${base}/api/health`)).json()).status, "ok");
    const created = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: WRITE, body: JSON.stringify({ template: "http-500-rate" }) });
    assert.equal(created.status, 201);
    const { results } = await created.json();
    const id = results[0].incidentId;
    const dash = await (await fetch(`${base}/api/dashboard`)).json();
    assert.equal(dash.metrics.activeIncidents, 1);
    assert.equal(dash.metrics.demoIncidents, 1);
    const list = await (await fetch(`${base}/api/incidents?severity=critical`)).json();
    assert.equal(list.incidents[0].id, id);
    const detail = await (await fetch(`${base}/api/incidents/${id}`)).json();
    assert.equal(detail.incident.isDemo, true);

    const patched = await fetch(`${base}/api/incidents/${id}`, { method: "PATCH", headers: WRITE, body: JSON.stringify({ status: "acknowledged" }) });
    assert.equal(patched.status, 200);
    const invalid = await fetch(`${base}/api/incidents/${id}`, { method: "PATCH", headers: WRITE, body: JSON.stringify({ status: "open" }) });
    assert.equal(invalid.status, 200, "acknowledged -> open is allowed");
    const conflict = await fetch(`${base}/api/incidents/${id}`, { method: "PATCH", headers: WRITE, body: JSON.stringify({ status: "nope" }) });
    assert.equal(conflict.status, 400);
    const after = await (await fetch(`${base}/api/incidents/${id}`)).json();
    assert.equal(after.incident.status, "open");
    assert.ok(after.timeline.some((event: { category: string }) => event.category === "status"));

    const investigate = await fetch(`${base}/api/incidents/${id}/investigate`, { method: "POST", headers: WRITE, body: "{}" });
    assert.equal(investigate.status, 202);
    const { investigation } = await investigate.json();
    assert.equal(investigation.tirion.state, "disabled");
    const fetched = await (await fetch(`${base}/api/investigations/${investigation.id}`)).json();
    assert.equal(fetched.investigation.hypothesis, null);
  });
});

test("API: write protection, validation, and error codes", async () => {
  await withServer(async (base, port) => {
    const noHeader = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    assert.equal(noHeader.status, 403);
    const crossOrigin = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: { ...WRITE, Origin: "http://evil.example" }, body: "{}" });
    assert.equal(crossOrigin.status, 403);
    const sameOrigin = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: { ...WRITE, Origin: `http://127.0.0.1:${port}` }, body: "{}" });
    assert.equal(sameOrigin.status, 201);
    const badJson = await fetch(`${base}/api/reports/generate`, { method: "POST", headers: WRITE, body: "{nope" });
    assert.equal(badJson.status, 400);
    const badType = await fetch(`${base}/api/reports/generate`, { method: "POST", headers: { "X-NightWatch-Client": "web", "Content-Type": "text/plain" }, body: "x" });
    assert.equal(badType.status, 415);
    const tooLarge = await fetch(`${base}/api/incidents/ingest`, { method: "POST", headers: INGEST, body: JSON.stringify({ source: "application", payload: { message: "x".repeat(1_100_000) } }) });
    assert.equal(tooLarge.status, 413);
    const ingestBadType = await fetch(`${base}/api/incidents/ingest?source=prometheus`, { method: "POST", headers: { ...INGEST, "Content-Type": "text/plain" }, body: "x" });
    assert.equal(ingestBadType.status, 415);
    const ingestBadJson = await fetch(`${base}/api/incidents/ingest?source=prometheus`, { method: "POST", headers: INGEST, body: "{nope" });
    assert.equal(ingestBadJson.status, 400);
    const invalidAlert = await fetch(`${base}/api/incidents/ingest`, { method: "POST", headers: INGEST, body: JSON.stringify({ source: "prometheus", payload: { alerts: [] } }) });
    assert.equal(invalidAlert.status, 422);
    const demoIngest = await fetch(`${base}/api/incidents/ingest`, { method: "POST", headers: INGEST, body: JSON.stringify({ source: "demo", payload: {} }) });
    assert.equal(demoIngest.status, 400);
    const viaQuery = await fetch(`${base}/api/incidents/ingest?source=prometheus`, { method: "POST", headers: INGEST, body: JSON.stringify(promAlert()) });
    assert.equal(viaQuery.status, 202);
    assert.equal((await fetch(`${base}/api/incidents/INC-404`)).status, 404);
    assert.equal((await fetch(`${base}/api/incidents/..%2F..%2Fetc`)).status, 400);
    assert.equal((await fetch(`${base}/api/nope`)).status, 404);
    const monitor = await fetch(`${base}/api/monitoring/start`, { method: "POST", headers: WRITE, body: "{}" });
    assert.equal(monitor.status, 403, "live monitoring is disabled by default");
    const reset = await fetch(`${base}/api/demo/reset`, { method: "POST", headers: WRITE, body: JSON.stringify({ confirm: "yes" }) });
    assert.equal(reset.status, 400);
  }, INGEST_ENV);
});

test("API: ingest bearer token, reports download, static assets, and no secrets in responses", async () => {
  const env = { PATH: "", NIGHTWATCH_INGEST_TOKEN: "ingest-canary-token", SONAR_TOKEN: "sonar-canary-secret" };
  await withServer(async (base) => {
    const bearer = await fetch(`${base}/api/incidents/ingest?source=application`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer ingest-canary-token" },
      body: JSON.stringify({ service: "payments", message: "boom", level: "error" }),
    });
    assert.equal(bearer.status, 202);
    const wrong = await fetch(`${base}/api/incidents/ingest?source=application`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer wrong" },
      body: JSON.stringify({ service: "payments", message: "boom", level: "error" }),
    });
    assert.equal(wrong.status, 403);

    const generated = await fetch(`${base}/api/reports/generate`, { method: "POST", headers: WRITE, body: JSON.stringify({ windowHours: 12 }) });
    assert.equal(generated.status, 201);
    const { report } = await generated.json();
    const download = await fetch(`${base}/api/reports/${report.id}/download`);
    assert.equal(download.headers.get("content-type"), "text/markdown; charset=utf-8");
    assert.match(download.headers.get("content-disposition") ?? "", /attachment/);
    assert.match(await download.text(), /# NightWatch Morning Report/);

    const integrations = await (await fetch(`${base}/api/integrations`)).text();
    assert.equal(integrations.includes("sonar-canary-secret"), false);
    assert.equal(integrations.includes("ingest-canary-token"), false);

    const index = await fetch(`${base}/`);
    assert.equal(index.status, 200);
    assert.match(index.headers.get("content-security-policy") ?? "", /default-src 'self'/);
    assert.match(await index.text(), /NightWatch/);
    assert.equal((await fetch(`${base}/app.js`)).status, 200);
    assert.equal((await fetch(`${base}/..%2Fpackage.json`)).status, 404);
    assert.equal((await fetch(`${base}/.env`)).status, 404);
  }, env);
});

/* ---------- Ingest authentication (no browser-header bypass) ---------- */

test("API: ingest requires the exact bearer token; browser header is never an alternative", async () => {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-ingest-auth-"));
  const logged: string[] = [];
  const originals = { log: console.log, error: console.error, warn: console.warn, info: console.info };
  for (const name of Object.keys(originals) as (keyof typeof originals)[]) {
    console[name] = (...args: unknown[]) => void logged.push(args.map(String).join(" "));
  }
  const app = await startNightWatch({ port: 0, storePath: join(dir, "store.json"), env: INGEST_ENV, importRuns: false, investigations: false, liveMonitoring: false });
  const base = `http://127.0.0.1:${app.port}`;
  const sameOrigin = `http://127.0.0.1:${app.port}`;
  const seen: string[] = [];
  const post = async (headers: Record<string, string>, body = JSON.stringify(promAlert({}, { alertname: "AuthProbe" }))) => {
    const response = await fetch(`${base}/api/incidents/ingest?source=prometheus`, { method: "POST", headers, body });
    seen.push(JSON.stringify([...response.headers]), await response.clone().text());
    return response;
  };
  const counts = () => {
    const data = app.store.read();
    return { incidents: data.incidents.length, rawEvents: data.rawEvents.length, failures: data.ingestionFailures.length, activity: data.activity.length };
  };
  try {
    const json = { "Content-Type": "application/json" };
    const before = counts();

    const rejected: Record<string, Record<string, string>> = {
      missing: json,
      wrong: { ...json, Authorization: "Bearer wrong-token-000000000000" },
      tokenPlusSuffix: { ...json, Authorization: `Bearer ${INGEST_TOKEN}x` },
      tokenPrefix: { ...json, Authorization: `Bearer ${INGEST_TOKEN.slice(0, -1)}` },
      schemeOnly: { ...json, Authorization: "Bearer" },
      emptyToken: { ...json, Authorization: "Bearer " },
      noScheme: { ...json, Authorization: INGEST_TOKEN },
      basicScheme: { ...json, Authorization: `Basic ${INGEST_TOKEN}` },
      extraParts: { ...json, Authorization: `Bearer ${INGEST_TOKEN} extra` },
      doubleSpace: { ...json, Authorization: `Bearer  ${INGEST_TOKEN}` },
      browserHeaderNoOrigin: { ...json, "X-NightWatch-Client": "web" },
      browserHeaderSameOrigin: { ...json, "X-NightWatch-Client": "web", Origin: sameOrigin },
      browserHeaderWrongToken: { ...json, "X-NightWatch-Client": "web", Origin: sameOrigin, Authorization: "Bearer wrong-token-000000000000" },
    };
    for (const [name, headers] of Object.entries(rejected)) {
      const response = await post(headers);
      assert.equal(response.status, 403, `${name} must be rejected`);
      assert.match((await response.json()).error, /bearer token/);
    }
    // An oversized unauthenticated body is rejected on auth before it is read.
    assert.equal((await post({ ...json, "X-NightWatch-Client": "web" }, JSON.stringify({ x: "y".repeat(1_100_000) }))).status, 403);

    assert.deepEqual(counts(), before, "rejected webhook requests create no incident, raw event, failure, or activity");

    const accepted = await post({ ...json, Authorization: `Bearer ${INGEST_TOKEN}` });
    assert.equal(accepted.status, 202);
    assert.equal((await accepted.json()).results[0].action, "created");
    const lowerScheme = await post({ ...json, Authorization: `bearer ${INGEST_TOKEN}` });
    assert.equal(lowerScheme.status, 202, "auth scheme is case-insensitive; the token is not");
    assert.equal(counts().incidents, 1);

    // Browser UI writes keep their same-origin mechanism and are not authorized by the bearer token.
    const demo = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: { ...WRITE, Origin: sameOrigin }, body: "{}" });
    assert.equal(demo.status, 201);
    const demoId = (await demo.json()).results[0].incidentId;
    const patch = await fetch(`${base}/api/incidents/${demoId}`, { method: "PATCH", headers: WRITE, body: JSON.stringify({ status: "acknowledged" }) });
    assert.equal(patch.status, 200);
    const bearerOnBrowserRoute = await fetch(`${base}/api/demo/incident`, { method: "POST", headers: { ...json, Authorization: `Bearer ${INGEST_TOKEN}` }, body: "{}" });
    assert.equal(bearerOnBrowserRoute.status, 403);

    const integrations = await (await fetch(`${base}/api/integrations`)).text();
    seen.push(integrations, JSON.stringify(app.store.read()));
    const status = JSON.parse(integrations);
    assert.equal(status.ingestTokenRequired, true);
    assert.equal(status.ingestEnabled, true);

    for (const text of [...seen, ...logged]) {
      assert.equal(text.includes(INGEST_TOKEN), false, "token must never appear in responses, store, or logs");
    }
  } finally {
    Object.assign(console, originals);
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("API: ingestion fails closed when the token is missing or invalid", async () => {
  for (const env of [{ PATH: "" }, { PATH: "", NIGHTWATCH_INGEST_TOKEN: "tiny-tok" }, { PATH: "", NIGHTWATCH_INGEST_TOKEN: "has spaces in token 1234" }]) {
    const dir = await mkdtemp(join(tmpdir(), "nightwatch-ingest-closed-"));
    const app = await startNightWatch({ port: 0, storePath: join(dir, "store.json"), env, importRuns: false, investigations: false, liveMonitoring: false });
    const base = `http://127.0.0.1:${app.port}`;
    try {
      const attempts: Record<string, string>[] = [
        { "Content-Type": "application/json" },
        { "Content-Type": "application/json", "X-NightWatch-Client": "web" },
        { "Content-Type": "application/json", "X-NightWatch-Client": "web", Origin: base },
        ...(env.NIGHTWATCH_INGEST_TOKEN ? [{ "Content-Type": "application/json", Authorization: `Bearer ${env.NIGHTWATCH_INGEST_TOKEN}` }] : []),
      ];
      for (const headers of attempts) {
        const response = await fetch(`${base}/api/incidents/ingest?source=prometheus`, { method: "POST", headers, body: JSON.stringify(promAlert()) });
        assert.equal(response.status, 403);
        const body = await response.text();
        assert.match(body, /ingestion is disabled/);
        if (env.NIGHTWATCH_INGEST_TOKEN) assert.equal(body.includes(env.NIGHTWATCH_INGEST_TOKEN), false);
      }
      const data = app.store.read();
      assert.equal(data.incidents.length + data.rawEvents.length + data.ingestionFailures.length, 0);
      const status = await (await fetch(`${base}/api/integrations`)).json();
      assert.equal(status.ingestTokenRequired, true);
      assert.equal(status.ingestEnabled, false);
      assert.equal(status.integrations.find((entry: { id: string }) => entry.id === "prometheus").state, "not_configured");
      // Browser writes are unaffected by the ingest token configuration.
      assert.equal((await fetch(`${base}/api/demo/incident`, { method: "POST", headers: WRITE, body: "{}" })).status, 201);
    } finally {
      await app.close();
      await rm(dir, { recursive: true, force: true });
    }
  }
});

/* ---------- Realistic webhook ingestion integration tests ---------- */

test("API integration: Prometheus Alertmanager webhook lifecycle (ingest, dedupe, resolve, persist)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-prom-webhook-"));
  const storePath = join(dir, "store.json");
  const env = { PATH: "", NIGHTWATCH_INGEST_TOKEN: "webhook-test-token" };
  const app = await startNightWatch({ port: 0, storePath, env, importRuns: false, investigations: false, liveMonitoring: false });
  const base = `http://127.0.0.1:${app.port}`;
  const authHeaders = { "Content-Type": "application/json", Authorization: "Bearer webhook-test-token" };
  try {
    const firingPayload = {
      version: "4",
      groupKey: '{}:{alertname="HighErrorRate"}',
      status: "firing",
      receiver: "nightwatch-webhook",
      alerts: [
        {
          status: "firing",
          labels: {
            alertname: "HighErrorRate",
            service: "checkout-api",
            severity: "warn",
            env: "production",
          },
          annotations: {
            summary: "HTTP 5xx rate above 5% on checkout-api",
            description: "5xx error ratio reached 6.4% over the last 5m.",
            value: "6.4",
            unit: "%",
          },
          startsAt: "2026-12-18T02:15:30+02:00",
          endsAt: "0001-01-01T00:00:00Z",
          generatorURL: "http://prometheus.internal/graph",
        },
      ],
    };

    const first = await fetch(`${base}/api/incidents/ingest?source=prometheus`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify(firingPayload),
    });
    assert.equal(first.status, 202);
    const firstBody = await first.json();
    assert.equal(firstBody.results[0].action, "created");
    const incidentId = firstBody.results[0].incidentId;

    const detail1 = await (await fetch(`${base}/api/incidents/${incidentId}`)).json();
    assert.equal(detail1.incident.source, "prometheus");
    assert.equal(detail1.incident.service, "checkout-api");
    assert.equal(detail1.incident.severity, "warning");
    assert.equal(detail1.incident.firstDetectedAt, "2026-12-18T00:15:30.000Z");
    assert.equal(detail1.incident.occurrenceCount, 1);

    // Repeated alert with higher severity updates existing open incident rather than duplicating.
    const repeatPayload = {
      ...firingPayload,
      alerts: [
        {
          ...firingPayload.alerts[0],
          labels: { ...firingPayload.alerts[0]!.labels, severity: "page" },
          startsAt: "2026-12-18T02:20:00+02:00",
        },
      ],
    };
    const second = await fetch(`${base}/api/incidents/ingest?source=prometheus`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify(repeatPayload),
    });
    assert.equal(second.status, 202);
    const secondBody = await second.json();
    assert.equal(secondBody.results[0].action, "deduplicated");
    assert.equal(secondBody.results[0].incidentId, incidentId);

    const detail2 = await (await fetch(`${base}/api/incidents/${incidentId}`)).json();
    assert.equal(detail2.incident.occurrenceCount, 2);
    assert.equal(detail2.incident.severity, "critical");

    // Resolved alert closes the open incident with source resolution note.
    const resolvedPayload = {
      ...firingPayload,
      status: "resolved",
      alerts: [
        {
          ...firingPayload.alerts[0],
          status: "resolved",
          endsAt: "2026-12-18T02:35:00+02:00",
        },
      ],
    };
    const third = await fetch(`${base}/api/incidents/ingest?source=prometheus`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify(resolvedPayload),
    });
    assert.equal(third.status, 202);
    const thirdBody = await third.json();
    assert.equal(thirdBody.results[0].action, "resolved_by_source");

    const detail3 = await (await fetch(`${base}/api/incidents/${incidentId}`)).json();
    assert.equal(detail3.incident.status, "resolved");
    assert.equal(detail3.incident.resolution.by, "source");
    assert.equal(detail3.incident.resolution.resolvedAt, "2026-12-18T00:35:00.000Z");
    assert.match(detail3.incident.resolution.note, /performed no remediation/);

    // Persisted on disk in isolated temp store.
    const reloaded = new NightWatchStore(storePath);
    assert.equal(reloaded.read().incidents.length, 1);
    assert.equal(reloaded.read().incidents[0]!.status, "resolved");
  } finally {
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("API integration: Grafana webhook, invalid payload recording, auth enforcement, and SonarCloud code-quality separation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-grafana-webhook-"));
  const storePath = join(dir, "store.json");
  const env = { PATH: "", NIGHTWATCH_INGEST_TOKEN: "grafana-webhook-token" };
  const app = await startNightWatch({ port: 0, storePath, env, importRuns: false, investigations: false, liveMonitoring: false });
  const base = `http://127.0.0.1:${app.port}`;
  const authHeaders = { "Content-Type": "application/json", Authorization: "Bearer grafana-webhook-token" };
  try {
    const grafanaPayload = {
      receiver: "nightwatch-grafana",
      status: "firing",
      title: "[FIRING:1] DB Pool Saturation",
      message: "Primary database pool above 90%",
      alerts: [
        {
          status: "firing",
          labels: {
            __alert_rule_title__: "DB Pool Saturation",
            app: "orders-db",
            severity: "P2",
            environment: "prod",
          },
          annotations: {
            summary: "Orders DB connection pool saturated",
            description: "Active connections at 94.2% of max pool.",
          },
          values: { pool_utilization_pct: 94.2 },
          startsAt: "2026-12-18T01:00:00Z",
          endsAt: "0001-01-01T00:00:00Z",
        },
      ],
    };

    // Auth enforced when NIGHTWATCH_INGEST_TOKEN is configured.
    const missingAuth = await fetch(`${base}/api/incidents/ingest?source=grafana`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(grafanaPayload),
    });
    assert.equal(missingAuth.status, 403);

    const wrongAuth = await fetch(`${base}/api/incidents/ingest?source=grafana`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer wrong-token" },
      body: JSON.stringify(grafanaPayload),
    });
    assert.equal(wrongAuth.status, 403);

    const okGrafana = await fetch(`${base}/api/incidents/ingest?source=grafana`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify(grafanaPayload),
    });
    assert.equal(okGrafana.status, 202);
    const { results } = await okGrafana.json();
    const id = results[0].incidentId;

    const detail = await (await fetch(`${base}/api/incidents/${id}`)).json();
    assert.equal(detail.incident.source, "grafana");
    assert.equal(detail.incident.service, "orders-db");
    assert.equal(detail.incident.severity, "high");
    assert.equal(detail.incident.environment, "prod");
    assert.equal(detail.incident.firstDetectedAt, "2026-12-18T01:00:00.000Z");

    // Invalid payload is rejected with 422 and recorded as a failure.
    const invalid = await fetch(`${base}/api/incidents/ingest?source=grafana`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ alerts: [{ status: "firing", labels: { alertname: "NoServiceLabel" } }] }),
    });
    assert.equal(invalid.status, 422);
    const invalidBody = await invalid.json();
    assert.ok(Array.isArray(invalidBody.details) && invalidBody.details.length > 0);
    assert.equal(app.store.read().ingestionFailures.length, 1);
    const failures = await (await fetch(`${base}/api/activity?category=failure`)).json();
    assert.equal(failures.activity.length, 1);

    // SonarCloud findings remain code-quality signals, never production outages.
    const sonar = await fetch(`${base}/api/incidents/ingest?source=sonarcloud`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        project: "nightwatch-sre",
        scope: "pr-1",
        issues: [
          {
            key: "AY-100",
            rule: "typescript:S1764",
            message: "Identical sub-expressions on both sides of operator",
            severity: "BLOCKER",
            component: "nightwatch-sre:src/check.ts",
            line: 12,
          },
        ],
      }),
    });
    assert.equal(sonar.status, 202);
    const services = await (await fetch(`${base}/api/services`)).json();
    const sonarService = services.services.find((svc: { id: string }) => svc.id === "code-nightwatch-sre");
    assert.equal(sonarService.health, "code-quality");
    const sonarIncidents = await (await fetch(`${base}/api/incidents?source=sonarcloud`)).json();
    assert.equal(sonarIncidents.incidents[0].category, "code-quality");
    assert.match(sonarIncidents.incidents[0].description, /not a production outage/);
  } finally {
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
