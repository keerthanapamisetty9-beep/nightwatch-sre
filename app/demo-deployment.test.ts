import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { installNetworkGuard } from "@future-agi/omega-core/testing";
import { generateDemoScenario } from "./demo.js";
import { DEMO_TARGET_REPOSITORY, DEMO_TARGET_REVISIONS } from "./demo-target.js";
import type { EvidenceItem, Incident, Investigation, StoreData } from "./domain.js";
import { startNightWatch } from "./server.js";
import { NightWatchStore } from "./store.js";
import { resolveInvestigationTarget } from "./targets.js";

installNetworkGuard();

const NOW = "2026-12-18T03:00:00.000Z";
const WRITE = { "Content-Type": "application/json", "X-NightWatch-Client": "web" };
const VALID = { service: "checkout-api", version: "1.42.1", environment: "demo", confirmed: true };
const offlineRepo = { ensureDemoRepo: async () => ({ path: "/nonexistent-demo-repo", ...DEMO_TARGET_REVISIONS }) };

/** A historical investigation shaped like INV-0004: it analyzed checkout-api at 1.42.0. */
function historicalInvestigation(incident: Incident, deployment: EvidenceItem): Investigation {
  return {
    id: "INV-0004",
    incidentId: incident.id,
    title: `Investigation of ${incident.title}`,
    status: "completed",
    startedAt: "2026-12-18T03:05:00.000Z",
    finishedAt: "2026-12-18T03:07:00.000Z",
    isDemo: true,
    tirionAnalysis: {
      status: "completed",
      target: { service: "checkout-api", repository: DEMO_TARGET_REPOSITORY, revision: DEMO_TARGET_REVISIONS.regression, provenance: "demo-fixture", isDemo: true },
      sessionId: "sess_historical",
    },
    unavailableEvidence: [],
    evidenceIds: [deployment.id],
  } as unknown as Investigation;
}

type Seed = "scenario" | "empty" | "live-deployment";

async function withDemoApp(
  seed: Seed,
  fn: (ctx: { base: string; port: number; storePath: string; before: StoreData; beforeText: string; incident: Incident | undefined }) => Promise<void>,
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "nightwatch-demo-deploy-test-"));
  const storePath = join(dir, "store.json");
  const seedStore = new NightWatchStore(storePath);
  let incident: Incident | undefined;
  if (seed !== "empty") {
    await generateDemoScenario(seedStore, NOW);
    const data = seedStore.read();
    incident = data.incidents.find((entry) => entry.service === "checkout-api")!;
    const deployment = data.evidence.find((item) => item.kind === "deployment")!;
    await seedStore.mutate((draft) => {
      draft.investigations.push(historicalInvestigation(incident!, deployment));
      if (seed === "live-deployment") {
        draft.evidence.push({
          id: "LIVE-DEPLOY-1",
          kind: "deployment",
          service: "checkout-api",
          environment: "production",
          observedAt: "2026-12-18T02:00:00.000Z",
          summary: "checkout-api deployment reported by a live source",
          data: { repository: "github.com/example/checkout-api", version: "9.9.9" },
          provenance: "live",
          isDemo: false,
        } as unknown as EvidenceItem);
      }
    });
  }
  await seedStore.mutate(() => undefined);
  const beforeText = await readFile(storePath, "utf8");
  const before = JSON.parse(beforeText) as StoreData;
  const app = await startNightWatch({ port: 0, storePath, env: { PATH: "" }, importRuns: false, investigations: false, liveMonitoring: false });
  try {
    assert.equal(await readFile(storePath, "utf8"), beforeText, "starting the app must not change the seeded store");
    await fn({ base: `http://127.0.0.1:${app.port}`, port: app.port, storePath, before, beforeText, incident });
  } finally {
    await app.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const post = (base: string, body: unknown, headers: Record<string, string> = WRITE) =>
  fetch(`${base}/api/demo/deployment`, { method: "POST", headers, body: JSON.stringify(body) });

const readStore = async (path: string) => JSON.parse(await readFile(path, "utf8")) as StoreData;

/* ---------- Recording ---------- */

test("recording the 1.42.1 demo deployment appends exactly one evidence item and one activity event", async () => {
  await withDemoApp("scenario", async ({ base, storePath, before, incident }) => {
    const status = await (await fetch(`${base}/api/demo/deployment`)).json();
    assert.equal(status.deployment.state, "available");
    assert.equal(status.deployment.currentVersion, "1.42.0");
    assert.equal(status.deployment.fixedVersion, "1.42.1");

    const response = await post(base, VALID);
    assert.equal(response.status, 201);
    const body = await response.json();
    assert.equal(body.recorded, true);
    assert.match(body.evidence.id, /^DEMO-EVD-\d{14}-deploy-fix$/);
    assert.equal(body.evidence.isDemo, true);
    assert.equal(body.evidence.provenance, "demo-fixture");
    assert.equal(body.evidence.data.revision, DEMO_TARGET_REVISIONS.fixed);
    assert.equal(body.evidence.data.previousRevision, DEMO_TARGET_REVISIONS.regression);
    assert.equal(body.deployment.state, "recorded");
    assert.equal(body.deployment.currentVersion, "1.42.1");

    const after = await readStore(storePath);
    // Only the tested operation changed the store: one appended evidence item and one appended activity event.
    assert.deepEqual(after.evidence, [...before.evidence, body.evidence]);
    assert.equal(after.activity.length, before.activity.length + 1);
    assert.deepEqual(after.activity.slice(0, -1), before.activity);
    for (const key of Object.keys(before) as (keyof StoreData)[]) {
      if (key !== "evidence" && key !== "activity") assert.deepEqual(after[key], before[key], `${key} changed`);
    }

    const event = after.activity.at(-1)!;
    const service = after.services.find((entry) => entry.name === "checkout-api" && entry.isDemo)!;
    assert.equal(event.category, "evidence");
    assert.equal(event.source, "operator");
    assert.equal(event.isDemo, true);
    assert.equal(event.serviceId, service.id);
    assert.equal(event.incidentId, null);
    assert.equal(event.investigationId, null);
    assert.match(event.message, /^\[DEMO\] Recorded demo deployment event checkout-api 1\.42\.0 -> 1\.42\.1/);
    assert.ok(event.message.includes(body.evidence.id));
    assert.match(event.message, /No software was deployed/);
    assert.ok(incident);
  });
});

test("existing deployment evidence and the historical INV-0004 record are unchanged and still resolve to 1.42.0", async () => {
  await withDemoApp("scenario", async ({ base, storePath, before, incident }) => {
    assert.equal((await post(base, VALID)).status, 201);
    const after = await readStore(storePath);
    for (const item of before.evidence) {
      assert.deepEqual(after.evidence.find((entry) => entry.id === item.id), item, `${item.id} changed`);
    }
    const historical = before.investigations.find((entry) => entry.id === "INV-0004")!;
    assert.deepEqual(after.investigations.find((entry) => entry.id === "INV-0004"), historical);
    assert.equal(historical.tirionAnalysis?.target.revision, DEMO_TARGET_REVISIONS.regression);
    assert.deepEqual(after.incidents, before.incidents);
    assert.deepEqual(after.rawEvents, before.rawEvents);

    const previous = await resolveInvestigationTarget(before, incident!, "checkout-api", offlineRepo);
    assert.ok(previous.ok);
    assert.equal(previous.target.revision, DEMO_TARGET_REVISIONS.regression);
  });
});

test("after recording, new investigations resolve checkout-api to the 1.42.1 revision", async () => {
  await withDemoApp("scenario", async ({ base, storePath, incident }) => {
    const { evidence } = await (await post(base, VALID)).json();
    const resolved = await resolveInvestigationTarget(await readStore(storePath), incident!, "checkout-api", offlineRepo);
    assert.ok(resolved.ok);
    assert.equal(resolved.target.revision, DEMO_TARGET_REVISIONS.fixed);
    assert.equal(resolved.target.previousRevision, DEMO_TARGET_REVISIONS.regression);
    assert.equal(resolved.target.deploymentEvidenceId, evidence.id);
  });
});

test("repeated and concurrent submissions never create a second deployment record", async () => {
  await withDemoApp("scenario", async ({ base, storePath }) => {
    const [first, second] = await Promise.all([post(base, VALID), post(base, VALID)]);
    const bodies = [await first.json(), await second.json()];
    assert.deepEqual([first.status, second.status].sort(), [200, 201]);
    assert.deepEqual(bodies.map((body) => body.recorded).sort(), [false, true]);
    assert.equal(bodies[0].evidence.id, bodies[1].evidence.id);

    const afterFirst = await readStore(storePath);
    const again = await post(base, VALID);
    assert.equal(again.status, 200);
    const body = await again.json();
    assert.equal(body.recorded, false);
    assert.equal(body.evidence.id, bodies[0].evidence.id);
    const afterRepeat = await readStore(storePath);
    assert.deepEqual(afterRepeat.evidence, afterFirst.evidence);
    assert.deepEqual(afterRepeat.activity, afterFirst.activity);
    const fixed = afterRepeat.evidence.filter((item) => (item.data as { revision?: string }).revision === DEMO_TARGET_REVISIONS.fixed);
    assert.equal(fixed.length, 1);
    assert.equal(afterRepeat.activity.filter((event) => /Recorded demo deployment event/.test(event.message)).length, 1);
  });
});

/* ---------- Rejections ---------- */

test("invalid service, version, confirmation, environment, or extra fields are rejected without changing the store", async () => {
  await withDemoApp("scenario", async ({ base, storePath, beforeText }) => {
    const cases: { readonly body: unknown; readonly error: RegExp }[] = [
      { body: { ...VALID, service: "payments-service" }, error: /service must be checkout-api/ },
      { body: { ...VALID, service: "checkout-api " }, error: /service must be checkout-api/ },
      { body: { ...VALID, version: "1.42.0" }, error: /version must be 1\.42\.1/ },
      { body: { ...VALID, version: "2.0.0" }, error: /version must be 1\.42\.1/ },
      { body: { ...VALID, version: 1.421 }, error: /version must be 1\.42\.1/ },
      { body: { ...VALID, confirmed: false }, error: /explicitly confirmed/ },
      { body: { service: "checkout-api", version: "1.42.1" }, error: /explicitly confirmed/ },
      { body: { ...VALID, environment: "production" }, error: /only demo deployments/ },
      { body: { ...VALID, environment: "live" }, error: /only demo deployments/ },
      { body: { ...VALID, evidence: { id: "X", revision: "deadbeef" } }, error: /unexpected field\(s\): evidence/ },
      { body: { ...VALID, revision: DEMO_TARGET_REVISIONS.fixed }, error: /unexpected field\(s\): revision/ },
      { body: [VALID], error: /JSON object/ },
    ];
    for (const entry of cases) {
      const response = await post(base, entry.body);
      assert.equal(response.status, 400, JSON.stringify(entry.body));
      assert.match((await response.json()).error, entry.error);
    }
    assert.equal(await readFile(storePath, "utf8"), beforeText);
  });
});

test("the demo deployment is refused when checkout-api has live deployment evidence or no 1.42.0 demo deployment", async () => {
  await withDemoApp("live-deployment", async ({ base, storePath, beforeText }) => {
    const status = await (await fetch(`${base}/api/demo/deployment`)).json();
    assert.equal(status.deployment.state, "unavailable");
    const response = await post(base, VALID);
    assert.equal(response.status, 409);
    assert.match((await response.json()).error, /live deployment evidence/);
    assert.equal((await readStore(storePath)).evidence.length, JSON.parse(beforeText).evidence.length);
    assert.deepEqual((await readStore(storePath)).evidence, JSON.parse(beforeText).evidence);
  });
  await withDemoApp("empty", async ({ base, storePath, before }) => {
    const response = await post(base, VALID);
    assert.equal(response.status, 409);
    assert.match((await response.json()).error, /No demo deployment of checkout-api 1\.42\.0/);
    const after = await readStore(storePath);
    assert.deepEqual(after.evidence, before.evidence);
    assert.deepEqual(after.activity, before.activity);
  });
});

test("demo deployment writes follow the browser write controls", async () => {
  await withDemoApp("scenario", async ({ base, port, storePath, beforeText }) => {
    const missingHeader = await post(base, VALID, { "Content-Type": "application/json" });
    assert.equal(missingHeader.status, 403);
    const crossOrigin = await post(base, VALID, { ...WRITE, Origin: "http://evil.example" });
    assert.equal(crossOrigin.status, 403);
    const wrongType = await fetch(`${base}/api/demo/deployment`, { method: "POST", headers: { "X-NightWatch-Client": "web", "Content-Type": "text/plain" }, body: JSON.stringify(VALID) });
    assert.equal(wrongType.status, 415);
    const sameOrigin = await post(base, VALID, { ...WRITE, Origin: `http://127.0.0.1:${port}` });
    assert.equal(sameOrigin.status, 201);
    assert.notEqual(await readFile(storePath, "utf8"), beforeText);
  });
});

/* ---------- UI flow ---------- */

interface DemoDeploymentModule {
  readonly DEMO_DEPLOYMENT_REQUEST: Record<string, unknown>;
  readonly DEMO_DEPLOYMENT_NOTICE: readonly string[];
  createDemoDeploymentFlow(record: (body: unknown) => Promise<unknown>): {
    readonly state: string;
    open(): void;
    cancel(): void;
    confirm(): Promise<unknown>;
  };
}

const loadUi = async () => (await import(pathToFileURL(resolve("web/demo-deployment.js")).href)) as DemoDeploymentModule;

test("UI: recording requires opening the confirmation step; cancel records nothing", async () => {
  const ui = await loadUi();
  const calls: unknown[] = [];
  const flow = ui.createDemoDeploymentFlow(async (body) => {
    calls.push(body);
    return { recorded: true };
  });
  assert.equal(flow.state, "idle");
  await assert.rejects(flow.confirm(), /Open the confirmation step/);
  assert.equal(calls.length, 0);

  flow.open();
  assert.equal(flow.state, "confirming");
  flow.cancel();
  assert.equal(flow.state, "idle");
  await assert.rejects(flow.confirm(), /Open the confirmation step/);
  assert.equal(calls.length, 0, "cancel must not record");

  flow.open();
  assert.deepEqual(await flow.confirm(), { recorded: true });
  assert.deepEqual(calls, [{ service: "checkout-api", version: "1.42.1", environment: "demo", confirmed: true }]);
  assert.equal(flow.state, "idle");
  await assert.rejects(flow.confirm(), /Open the confirmation step/, "each recording needs a fresh confirmation");
  assert.equal(calls.length, 1);
});

test("UI: a failed recording returns to idle, and the confirmation text states the demo-only limits", async () => {
  const ui = await loadUi();
  const flow = ui.createDemoDeploymentFlow(async () => {
    throw new Error("server said no");
  });
  flow.open();
  await assert.rejects(flow.confirm(), /server said no/);
  assert.equal(flow.state, "idle");

  const notice = ui.DEMO_DEPLOYMENT_NOTICE.join("\n");
  assert.match(notice, /records a DEMO deployment event only/);
  assert.match(notice, /does not deploy software or modify a real service/);
  assert.match(notice, /does not modify source code/);
  assert.match(notice, /does not change existing incidents or investigations/);
  assert.match(notice, /New investigations may use the new deployment evidence/);
  assert.deepEqual(Object.keys(ui.DEMO_DEPLOYMENT_REQUEST).sort(), ["environment", "service", "version"]);

  const app = await readFile("web/app.js", "utf8");
  assert.match(app, /data-action="demo-deploy-open">Record deployment to \$\{deployment\.fixedVersion\}/);
  assert.match(app, /case "demo-deploy-confirm": \{\s*try \{\s*const result = await demoDeployFlow\.confirm\(\);/);
  assert.equal(app.match(/api\("\/demo\/deployment", \{ method: "POST"/g)?.length, 1, "the only POST goes through the confirmation flow");
});
