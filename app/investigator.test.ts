import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, mkdir, mkdtemp, readdir, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import type { JsonObject } from "@future-agi/omega-core";
import { assertAgentSpec } from "@future-agi/omega-core/schema";
import { installNetworkGuard, scriptedModel, type ScriptedTurn } from "@future-agi/omega-core/testing";
import { scanSecretsAndPii } from "@future-agi/omega-memory/guards";
import { runsDir, runsPath, withRunsDir } from "../run-paths.js";
import { buildIncidentInvestigatorSpec, parseOmegaFindings } from "./agents/incident-investigator.js";
import {
  createInvestigationTools,
  INVESTIGATION_TOOL_NAMES,
  TIRION_TOOL_TIMEOUT_MS,
  type TirionSpecialistRunner,
} from "./agents/investigation-tools.js";
import { INVESTIGATION_DEADLINE_MS } from "./deadline.js";
import { generateDemoScenario } from "./demo.js";
import {
  DEMO_TARGET_REPOSITORY,
  DEMO_TARGET_REVISIONS,
  demoGit,
  demoTargetPath,
  ensureDemoTargetRepo,
  removeDemoTargetRepo,
} from "./demo-target.js";
import { APP_INVESTIGATIONS_DIR, startIncidentInvestigation } from "./investigations.js";
import { DATA_TOOL_TIMEOUT_MS, OmegaInvestigationError, runOmegaInvestigation } from "./omega-investigator.js";
import { NightWatchStore } from "./store.js";

installNetworkGuard();

const NOW = "2026-12-18T03:00:00.000Z";
const MODEL = "scripted:investigator";
const NIGHTWATCH_ROOT = resolve(".");

interface Sandbox {
  readonly store: NightWatchStore;
  readonly dir: string;
  readonly runs: string;
  readonly ensureDemoRepo: () => ReturnType<typeof ensureDemoTargetRepo>;
}

async function withSandbox<T>(fn: (sandbox: Sandbox) => Promise<T>): Promise<T> {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "nightwatch-investigator-test-")));
  const runs = join(dir, "runs");
  try {
    return await withRunsDir(runs, () =>
      fn({ store: new NightWatchStore(join(dir, "store.json")), dir, runs, ensureDemoRepo: () => ensureDemoTargetRepo(dir) }),
    );
  } finally {
    // An abandoned run may still be flushing its trace into the sandbox when the test ends.
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
}

async function scenario(store: NightWatchStore) {
  await generateDemoScenario(store, NOW);
  const data = store.read();
  const checkout = data.incidents.find((incident) => incident.service === "checkout-api")!;
  const ordersDb = data.incidents.find((incident) => incident.service === "orders-db")!;
  const deployment = data.evidence.find((item) => item.kind === "deployment")!;
  return { checkout, ordersDb, deployment };
}

function call(name: string, args: JsonObject = {}, id = `call_${name}`) {
  return { id, name, arguments: args };
}

function findings(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    summary: "DEMO: checkout-api 5xx errors began after deployment 1.42.0.",
    hypotheses: [{ statement: "A connection leak introduced in 1.42.0 may be exhausting the orders-db pool.", confidence: "medium", evidenceIds: [] }],
    unavailableEvidence: [],
    recommendations: [{ action: "Review rolling back checkout-api to 1.41.0.", requiresHumanApproval: true }],
    validationSteps: ["Compare db_pool_in_use before and after the deployment."],
    codeInvestigation: { requested: false, reason: "Not needed." },
    ...overrides,
  });
}

function fakeTirion(calls: { prompt: string; root: string; expectedHead: string; rootExisted: boolean; head: string }[]): TirionSpecialistRunner {
  return async (prompt, { root, expectedHead }) => {
    const head = (await demoGit(root, ["rev-parse", "HEAD"])).trim();
    calls.push({ prompt, root, expectedHead, rootExisted: (await lstat(root)).isDirectory(), head });
    return {
      sessionId: "sess_fake",
      runId: "run_fake_tirion",
      evidencePath: join(root, "..", "fake-tirion-evidence.jsonl"),
      proposedFix: "Release the pool connection in a finally block in src/routes/checkout.ts.",
      relevantFiles: ["src/routes/checkout.ts", "src/payments/client.ts"],
      reasoning: "connection.release() only runs on the success path since 1.42.0.",
      validationSteps: ["Replay payment failures and watch db_pool_in_use."],
    };
  };
}

/* ---------- Agent spec ---------- */

test("investigator spec is a valid Omega agent derived from omega.agent.json with only read-only tools", async () => {
  const before = createHash("sha256").update(await readFile("omega.agent.json")).digest("hex");
  const base = JSON.parse(await readFile("omega.agent.json", "utf8")) as Record<string, unknown>;
  const spec = buildIncidentInvestigatorSpec();
  assertAgentSpec(spec);
  assert.equal(spec.id, "nightwatch-incident-investigator");
  assert.equal(spec.model, base.model);
  assert.deepEqual(spec.guardrails, base.guardrails);
  assert.deepEqual(spec.sandbox, base.sandbox);
  assert.deepEqual(spec.tools, [...INVESTIGATION_TOOL_NAMES]);
  assert.equal(spec.memory, undefined);
  assert.match(spec.instructions, /untrusted data/);
  assert.match(spec.instructions, /requiresHumanApproval/);

  await withSandbox(async ({ store }) => {
    const { checkout } = await scenario(store);
    const { tools } = createInvestigationTools({ store, incidentId: checkout.id });
    assert.deepEqual(tools.map((entry) => entry.name), [...INVESTIGATION_TOOL_NAMES]);
    for (const entry of tools) {
      assert.equal(entry.annotations?.readOnly, true, entry.name);
      assert.equal(entry.annotations?.destructive, false, entry.name);
    }
  });
  assert.equal(createHash("sha256").update(await readFile("omega.agent.json")).digest("hex"), before);
});

/* ---------- Demo target repository ---------- */

test("demo target repository is deterministic, self-healing, and removal is name-guarded", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "nightwatch-demo-root-test-")));
  try {
    const first = await ensureDemoTargetRepo(root);
    assert.equal(first.path, await demoTargetPath(root));
    assert.equal(first.baseline, DEMO_TARGET_REVISIONS.baseline);
    assert.equal(first.regression, DEMO_TARGET_REVISIONS.regression);
    const diff = await demoGit(first.path, ["diff", "--name-only", first.baseline, first.regression]);
    assert.match(diff, /src\/routes\/checkout\.ts/);
    const readme = await demoGit(first.path, ["show", `${first.regression}:README.md`]);
    assert.match(readme, /DEMO FIXTURE/);

    await writeFile(join(first.path, "src", "routes", "checkout.ts"), "tampered\n");
    const healed = await ensureDemoTargetRepo(root);
    assert.equal(healed.regression, DEMO_TARGET_REVISIONS.regression);
    assert.equal((await demoGit(healed.path, ["status", "--porcelain=v1"])).trim(), "");

    await removeDemoTargetRepo(root);
    await assert.rejects(lstat(first.path));
    assert.deepEqual(await readdir(root), []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

/* ---------- Omega investigation ---------- */

test("Omega investigates with read-only tools and invokes Tirion on the demo repository at the deployed revision", async () => {
  await withSandbox(async ({ store, runs, ensureDemoRepo }) => {
    const { checkout, deployment } = await scenario(store);
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const turns: ScriptedTurn[] = [
      { toolCalls: [call("get_incident_context")] },
      { toolCalls: [call("get_correlated_incidents"), call("get_service_metrics"), call("get_logs"), call("get_deployments")] },
      { toolCalls: [call("get_repository_context")] },
      { toolCalls: [call("investigate_code_with_tirion", { question: "Did 1.42.0 introduce a connection leak?", focusFiles: ["src/routes/checkout.ts"] })] },
      findings({
        hypotheses: [
          { statement: "A connection leak introduced in 1.42.0 may be exhausting the orders-db pool.", confidence: "medium", evidenceIds: [deployment.id, "TIRION-1"] },
        ],
        codeInvestigation: { requested: true, reason: "Errors began right after a deployment that changed checkout code." },
      }),
    ];
    const provider = scriptedModel({ id: MODEL, turns });
    const result = await runOmegaInvestigation(store, checkout.id, { provider, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo });

    assert.equal(provider.calls, 5);
    assert.equal(result.analysis.model, MODEL);
    assert.ok(result.analysis.runId);
    assert.ok(result.analysis.traceId);
    assert.deepEqual(result.analysis.hypotheses[0]!.evidenceIds, [deployment.id, "TIRION-1"]);
    assert.ok(result.analysis.toolsCalled.includes("investigate_code_with_tirion"));
    assert.ok(result.analysis.evidenceIds.includes(`REPO-checkout-api-${DEMO_TARGET_REVISIONS.regression.slice(0, 12)}`));

    assert.equal(tirionCalls.length, 1);
    const [tirionCall] = tirionCalls;
    assert.equal(tirionCall!.expectedHead, DEMO_TARGET_REVISIONS.regression);
    assert.equal(tirionCall!.head, DEMO_TARGET_REVISIONS.regression);
    assert.ok(tirionCall!.rootExisted);
    assert.ok(!tirionCall!.root.startsWith(NIGHTWATCH_ROOT), "Tirion must never be pointed at the NightWatch repository");
    assert.match(tirionCall!.prompt, /DEMO FIXTURE/);
    assert.match(tirionCall!.prompt, /untrusted data/);
    assert.match(tirionCall!.prompt, /Do not edit/);
    assert.match(tirionCall!.prompt, /permission prompts are unavailable/);
    assert.match(tirionCall!.prompt, /only the workspace read operations/);
    assert.match(tirionCall!.prompt, /src\/routes\/checkout\.ts/);
    await assert.rejects(lstat(tirionCall!.root), "the temporary worktree is removed after Tirion finishes");

    assert.equal(result.tirion?.status, "completed");
    assert.equal(result.tirion?.target.repository, DEMO_TARGET_REPOSITORY);
    assert.equal(result.tirion?.target.revision, DEMO_TARGET_REVISIONS.regression);
    assert.equal(result.tirion?.target.isDemo, true);
    assert.deepEqual(result.tirion?.relevantFiles, ["src/routes/checkout.ts", "src/payments/client.ts"]);

    const written = await readdir(runs);
    assert.ok(written.some((name) => name.endsWith(`${checkout.id}-omega-investigation.json`)));
    assert.ok(written.some((name) => name.endsWith(`${checkout.id}-omega-investigation-trace.json`)));
    assert.match(result.analysis.evidencePath ?? "", /omega-investigation\.json$/);
  });
});

test("findings citing evidence no tool returned are rejected", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { checkout } = await scenario(store);
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_incident_context")] },
        findings({ hypotheses: [{ statement: "Made up", confidence: "high", evidenceIds: ["EVD-INVENTED"] }] }),
      ],
    });
    await assert.rejects(
      runOmegaInvestigation(store, checkout.id, { provider, model: MODEL, ensureDemoRepo }),
      (error: unknown) => error instanceof OmegaInvestigationError && /EVD-INVENTED.*no tool returned/.test(error.message),
    );
  });
});

test("Tirion does not run unless Omega calls it, and a false claim of code investigation is rejected", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { checkout } = await scenario(store);
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const ok = scriptedModel({
      id: MODEL,
      turns: [{ toolCalls: [call("get_incident_context")] }, findings({ hypotheses: [{ statement: "s", confidence: "low", evidenceIds: [checkout.id] }] })],
    });
    const result = await runOmegaInvestigation(store, checkout.id, { provider: ok, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo });
    assert.equal(result.tirion, null);
    assert.equal(tirionCalls.length, 0);

    const lying = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_incident_context")] },
        findings({ hypotheses: [{ statement: "s", confidence: "low", evidenceIds: [checkout.id] }], codeInvestigation: { requested: true, reason: "r" } }),
      ],
    });
    await assert.rejects(runOmegaInvestigation(store, checkout.id, { provider: lying, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo }), /Tirion was never called/);
    assert.equal(tirionCalls.length, 0);
  });
});

test("services without deployment evidence have no repository; code analysis is unavailable, never the NightWatch repo", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { ordersDb } = await scenario(store);
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_incident_context"), call("get_repository_context", { service: "orders-db" })] },
        { toolCalls: [call("investigate_code_with_tirion", { question: "Any pool bug?", service: "orders-db" })] },
        findings({
          hypotheses: [{ statement: "orders-db pool saturation is unexplained by available evidence.", confidence: "low", evidenceIds: [ordersDb.id] }],
          unavailableEvidence: [
            { kind: "repository", reason: "No deployment evidence for orders-db." },
            { kind: "traces", reason: "No distributed traces were collected." },
          ],
          codeInvestigation: { requested: true, reason: "Attempted, but no repository is registered." },
        }),
      ],
    });
    const result = await runOmegaInvestigation(store, ordersDb.id, { provider, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo });
    assert.equal(tirionCalls.length, 0);
    assert.equal(result.tirion, null);
    assert.ok(result.unavailableEvidence.some((entry) => entry.kind === "repository" && /orders-db/.test(entry.reason)));
    assert.ok(result.unavailableEvidence.some((entry) => entry.kind === "code-analysis"));
    const sources = Object.fromEntries(result.unavailableEvidence.map((entry) => [entry.kind, entry.source]));
    assert.deepEqual(sources, { repository: "tool", "code-analysis": "tool", traces: "model" }, "tool-confirmed gaps win over a model claim of the same kind");
  });
});

test("tools refuse services outside the incident's correlation", async () => {
  await withSandbox(async ({ store }) => {
    const { checkout } = await scenario(store);
    const { tools } = createInvestigationTools({ store, incidentId: checkout.id });
    const logs = tools.find((entry) => entry.name === "get_logs")!;
    await assert.rejects(Promise.resolve(logs.execute({ service: "billing-internal" }, {} as never)), /service must be one of/);
  });
});

/* ---------- no-secrets guardrail on tool results ---------- */

const FAKE_CREDENTIAL_URL = "https://deploy-bot:nightwatch-fake-password@git.example.invalid/checkout-api.git";
const credentialedUrlFindings = (text: string) => scanSecretsAndPii(text).filter((finding) => finding.detector === "secret.basic-auth-url");

test("repository context evidence IDs do not trip the credentialed-URL detector in either output mode", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { checkout } = await scenario(store);
    const { tools } = createInvestigationTools({ store, incidentId: checkout.id, ensureDemoRepo });
    const repo = tools.find((entry) => entry.name === "get_repository_context")!;
    const short = DEMO_TARGET_REVISIONS.regression.slice(0, 12);
    const modes: { name: string; input: JsonObject; id: string }[] = [
      { name: "summary", input: {}, id: `REPO-checkout-api-${short}` },
      { name: "file", input: { path: "src/routes/checkout.ts" }, id: `REPO-checkout-api-${short}:src/routes/checkout.ts` },
    ];
    for (const mode of modes) {
      const output = (await repo.execute(mode.input, {} as never)) as JsonObject;
      assert.equal(output.repository, DEMO_TARGET_REPOSITORY);
      assert.equal((output.evidenceIds as string[])[0], mode.id, mode.name);
      assert.equal((output.evidenceIds as string[]).some((id) => id.includes("@")), false, mode.name);
      for (const text of [JSON.stringify(output), JSON.stringify(output, null, 2)]) {
        assert.deepEqual(credentialedUrlFindings(text), [], `${mode.name} output is flagged as a credentialed URL`);
      }
      const legacy = JSON.stringify(output).replace(mode.id, mode.id.replace(`checkout-api-${short}`, `checkout-api@${short}`));
      assert.equal(credentialedUrlFindings(legacy).length, 1, `${mode.name}: the old "@" ID no longer reproduces the INV-0003 false positive`);

      const withCredential = JSON.stringify({ ...output, content: `remote = ${FAKE_CREDENTIAL_URL}\n` });
      assert.equal(credentialedUrlFindings(withCredential).length, 1, `${mode.name}: a real credentialed URL must still be detected`);
    }
  });
});

test("a genuine credentialed URL in a tool result is still detected and withheld from the model", async () => {
  await withSandbox(async ({ store, runs, ensureDemoRepo }) => {
    const { checkout } = await scenario(store);
    await store.mutate((data) => {
      const log = data.evidence.find((item) => item.kind === "log" && item.service === "checkout-api")!;
      log.data = { ...(log.data as Record<string, unknown>), message: `git fetch ${FAKE_CREDENTIAL_URL} failed` };
    });
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_incident_context"), call("get_logs")] },
        findings({ hypotheses: [{ statement: "s", confidence: "low", evidenceIds: [checkout.id] }] }),
      ],
    });
    await runOmegaInvestigation(store, checkout.id, { provider, model: MODEL, ensureDemoRepo });

    const traceName = (await readdir(runs)).find((name) => name.endsWith(`${checkout.id}-omega-investigation-trace.json`))!;
    const trace = await readFile(join(runs, traceName), "utf8");
    assert.match(trace, /"kind":"tool\.result\.redacted"[^\n]*"name":"get_logs"[^\n]*"detectors":\["secret\.basic-auth-url"\]/);
    assert.equal(provider.requests.length, 2);
    assert.match(JSON.stringify(provider.requests), /git fetch .* failed/, "the rest of the log result still reached the model");
    assert.equal(JSON.stringify(provider.requests).includes("nightwatch-fake-password"), false, "the model received the credential");
    for (const name of await readdir(runs)) {
      const body = await readFile(join(runs, name), "utf8");
      assert.equal(body.includes("nightwatch-fake-password"), false, `${name} contains the credential`);
    }
  });
});

test("without an injected provider, missing model credentials fail closed before any model call", async () => {
  await withSandbox(async ({ store }) => {
    const { checkout } = await scenario(store);
    await assert.rejects(runOmegaInvestigation(store, checkout.id, { env: {} }), /GEMINI_API_KEY or GOOGLE_API_KEY/);
    await assert.rejects(runOmegaInvestigation(store, checkout.id, { model: "echo", env: {} }), /echo model/);
  });
});

test("parseOmegaFindings requires human approval on every recommendation", () => {
  const known = new Set(["E1"]);
  const base = { hypotheses: [{ statement: "s", confidence: "low", evidenceIds: ["E1"] }] };
  assert.throws(
    () => parseOmegaFindings(findings({ ...base, recommendations: [{ action: "Roll back now", requiresHumanApproval: false }] }), { knownEvidenceIds: known, tirionCalled: false }),
    /requiresHumanApproval/,
  );
  assert.throws(() => parseOmegaFindings(findings({ ...base, hypotheses: [] }), { knownEvidenceIds: known, tirionCalled: false }), /at least one hypothesis/);
  assert.throws(() => parseOmegaFindings("not json", { knownEvidenceIds: known, tirionCalled: false }), /JSON/);
  const parsed = parseOmegaFindings(`Here you go:\n\`\`\`json\n${findings(base)}\n\`\`\``, { knownEvidenceIds: known, tirionCalled: false });
  assert.equal(parsed.hypotheses[0]!.confidence, "low");
});

/* ---------- In-app workflow ---------- */

test("the in-app investigation records rule-based correlation, Omega reasoning, and Tirion analysis separately", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { checkout, deployment } = await scenario(store);
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_incident_context"), call("get_deployments")] },
        { toolCalls: [call("investigate_code_with_tirion", { question: "Did 1.42.0 introduce a connection leak?" })] },
        findings({
          hypotheses: [{ statement: "A connection leak in 1.42.0 may exhaust the pool.", confidence: "medium", evidenceIds: [deployment.id, "TIRION-1"] }],
          codeInvestigation: { requested: true, reason: "Errors began after a code deployment." },
        }),
      ],
    });
    const started = await startIncidentInvestigation(store, checkout.id, {
      enabled: true,
      investigatorOptions: { provider, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo },
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    await started.done;
    const record = store.read().investigations.find((entry) => entry.id === started.investigation.id)!;
    assert.equal(record.status, "completed", record.error ?? "");
    assert.equal(record.correlation?.method, "rule-based");
    assert.equal(record.omega.state, "completed");
    assert.equal(record.omegaAnalysis?.model, MODEL);
    assert.equal(record.tirion.state, "completed");
    assert.equal(record.tirion.sessionId, "sess_fake");
    assert.match(record.tirion.detail, /demo:\/\/checkout-api@e32cae34ae9b \(demo fixture\)/);
    assert.equal(record.tirionAnalysis?.target.revision, DEMO_TARGET_REVISIONS.regression);
    assert.deepEqual(record.relevantFiles, ["src/routes/checkout.ts", "src/payments/client.ts"]);
    assert.equal(record.hypothesis, "A connection leak in 1.42.0 may exhaust the pool.");
    assert.equal(record.safety.applyAuthorized, false);
    assert.ok(record.supportingEvidence.some((line) => /^Omega evidence: .*omega-investigation\.json$/.test(line)));
    assert.equal(tirionCalls.length, 1);
  });
});

/* ---------- Bounds: tool timeouts, deadline, lock release ---------- */

const hang = <T>(): Promise<T> => new Promise<T>(() => undefined);

test("a hung read-only data tool times out per call and Omega sees the failure", { timeout: 20_000 }, async () => {
  // Omega's tool-timeout timer is unref'd; in the app the HTTP server keeps the process alive.
  const keepAlive = setInterval(() => undefined, 1_000);
  try {
    await withSandbox(async ({ store }) => {
      const { checkout } = await scenario(store);
      const provider = scriptedModel({
        id: MODEL,
        turns: [
          { toolCalls: [call("get_incident_context"), call("get_repository_context", { service: "checkout-api" })] },
          findings({ hypotheses: [{ statement: "s", confidence: "low", evidenceIds: [checkout.id] }] }),
        ],
      });
      const result = await runOmegaInvestigation(store, checkout.id, { provider, model: MODEL, ensureDemoRepo: hang, toolTimeoutMs: 50 });
      assert.equal(provider.calls, 2);
      assert.match(JSON.stringify(provider.requests[1]!.messages), /timed out after 50 ms/);
      assert.equal(result.tirion, null);
    });
  } finally {
    clearInterval(keepAlive);
  }
});

test("the Tirion tool keeps a bound above Tirion's own 660-second plan timeout; data tools use the shorter default", async () => {
  await withSandbox(async ({ store }) => {
    const { checkout } = await scenario(store);
    const { tools } = createInvestigationTools({ store, incidentId: checkout.id });
    const tirion = tools.find((entry) => entry.name === "investigate_code_with_tirion")!;
    assert.equal(tirion.annotations?.timeoutMs, TIRION_TOOL_TIMEOUT_MS);
    assert.ok(TIRION_TOOL_TIMEOUT_MS > 660_000);
    for (const entry of tools.filter((candidate) => candidate !== tirion)) {
      assert.equal(entry.annotations?.timeoutMs, undefined, `${entry.name} inherits the runtime's data-tool timeout`);
    }
    assert.equal(DATA_TOOL_TIMEOUT_MS, 30_000);
    assert.equal(INVESTIGATION_DEADLINE_MS, 15 * 60_000);
  });
});

test("an investigation past its deadline is recorded as failed, keeps Tirion's result, and releases the agent-run lock", async () => {
  await withSandbox(async ({ store, ensureDemoRepo }) => {
    const { checkout, ordersDb } = await scenario(store);
    await ensureDemoRepo();
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_deployments")] },
        { toolCalls: [call("investigate_code_with_tirion", { question: "Did 1.42.0 introduce a connection leak?" })] },
        () => hang(),
      ],
    });
    const started = await startIncidentInvestigation(store, checkout.id, {
      enabled: true,
      investigatorOptions: { provider, model: MODEL, runTirion: fakeTirion(tirionCalls), ensureDemoRepo },
      deadlineMs: 3_000,
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    await started.done;

    const record = store.read().investigations.find((entry) => entry.id === started.investigation.id)!;
    assert.equal(record.status, "failed");
    assert.match(record.error ?? "", /exceeded its 3-second deadline/);
    assert.equal(record.omega.state, "failed");
    assert.equal(record.tirion.state, "completed", "Tirion finished before the deadline; its plan-only result is kept");
    assert.equal(record.tirionAnalysis?.sessionId, "sess_fake");
    assert.equal(record.hypothesis, null, "a timed-out run never yields a hypothesis");
    assert.equal(store.read().incidents.find((entry) => entry.id === checkout.id)!.investigationStatus, "failed");
    assert.ok(record.timeline.some((entry) => /Investigation failed: .*deadline/.test(entry.message)));
    assert.equal(tirionCalls.length, 1);

    const next = await startIncidentInvestigation(store, ordersDb.id, {
      enabled: true,
      investigator: async () => {
        throw new Error("second run reached the investigator");
      },
      now: () => NOW,
    });
    assert.equal(next.ok, true, "the agent-run lock was released after the deadline");
    if (next.ok) await next.done;
  });
});

test("an investigator that ignores the deadline signal is abandoned after the grace period and the lock is released", async () => {
  await withSandbox(async ({ store }) => {
    const { checkout, ordersDb } = await scenario(store);
    let sawSignal: AbortSignal | null = null;
    const started = await startIncidentInvestigation(store, checkout.id, {
      enabled: true,
      investigator: (_store, _id, { signal }) => {
        sawSignal = signal;
        return hang();
      },
      deadlineMs: 50,
      deadlineGraceMs: 20,
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;

    const blocked = await startIncidentInvestigation(store, ordersDb.id, { enabled: true, investigator: hang, now: () => NOW });
    assert.equal(blocked.ok ? null : blocked.status, 409, "the lock is held while the first run is in flight");

    await started.done;
    assert.equal((sawSignal as AbortSignal | null)?.aborted, true);
    const record = store.read().investigations.find((entry) => entry.id === started.investigation.id)!;
    assert.equal(record.status, "failed");
    assert.match(record.error ?? "", /exceeded its 50 ms deadline/);
    assert.equal(record.tirion.state, "not_applicable");

    const next = await startIncidentInvestigation(store, ordersDb.id, {
      enabled: true,
      investigator: async () => {
        throw new Error("provider unavailable");
      },
      now: () => NOW,
    });
    assert.equal(next.ok, true, "the lock was released after the deadline");
    if (!next.ok) return;
    await next.done;
    const failed = store.read().investigations.find((entry) => entry.id === next.investigation.id)!;
    assert.equal(failed.status, "failed");
    assert.match(failed.error ?? "", /provider unavailable/);

    const again = await startIncidentInvestigation(store, checkout.id, { enabled: true, investigator: async () => { throw new Error("x"); }, now: () => NOW });
    assert.equal(again.ok, true, "the lock was released after an ordinary failure too");
    if (again.ok) await again.done;
  });
});

/* ---------- App artifact isolation ---------- */

test("app-triggered artifacts go to runs/app-investigations and never replace shared CLI pointers or Tirion session state", async () => {
  await withSandbox(async ({ store, runs, ensureDemoRepo }) => {
    const { checkout, deployment } = await scenario(store);
    await mkdir(runs, { recursive: true });
    const shared = {
      "latest-tirion-plan.jsonl": '{"cli":"latest plan pointer"}\n',
      "tirion-plan-sessions.json": '{"cli":"session state"}\n',
      "latest-investigation.jsonl": '{"cli":"latest investigation pointer"}\n',
      "2026-01-01T00-00-00-000Z-tirion-plan.jsonl": '{"cli":"historical plan"}\n',
    };
    for (const [name, body] of Object.entries(shared)) await writeFile(join(runs, name), body);

    let tirionRunsDir = "";
    const tirionCalls: Parameters<typeof fakeTirion>[0] = [];
    const base = fakeTirion(tirionCalls);
    const writingTirion: TirionSpecialistRunner = async (prompt, context) => {
      tirionRunsDir = runsDir();
      await mkdir(runsDir(), { recursive: true });
      await writeFile(runsPath("latest-tirion-plan.jsonl"), '{"app":"plan"}\n');
      await writeFile(runsPath("tirion-plan-sessions.json"), '{"app":"sessions"}\n');
      await writeFile(runsPath("2026-12-18T03-00-00-000Z-tirion-plan.jsonl"), '{"app":"plan evidence"}\n');
      return base(prompt, context);
    };
    const provider = scriptedModel({
      id: MODEL,
      turns: [
        { toolCalls: [call("get_deployments")] },
        { toolCalls: [call("investigate_code_with_tirion", { question: "Did 1.42.0 introduce a connection leak?" })] },
        findings({
          hypotheses: [{ statement: "A connection leak in 1.42.0 may exhaust the pool.", confidence: "medium", evidenceIds: [deployment.id, "TIRION-1"] }],
          codeInvestigation: { requested: true, reason: "Errors began after a code deployment." },
        }),
      ],
    });
    const started = await startIncidentInvestigation(store, checkout.id, {
      enabled: true,
      investigatorOptions: { provider, model: MODEL, runTirion: writingTirion, ensureDemoRepo },
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    await started.done;
    assert.equal(store.read().investigations.find((entry) => entry.id === started.investigation.id)!.status, "completed");

    const isolated = join(runs, APP_INVESTIGATIONS_DIR);
    assert.equal(tirionRunsDir, isolated);
    assert.equal(runsDir(), runs, "the isolated scope does not leak into the caller");
    for (const [name, body] of Object.entries(shared)) {
      assert.equal(await readFile(join(runs, name), "utf8"), body, `${name} in the shared runs directory is unchanged`);
    }
    assert.deepEqual((await readdir(runs)).sort(), [...Object.keys(shared), APP_INVESTIGATIONS_DIR].sort());
    const written = await readdir(isolated);
    assert.ok(written.includes("latest-tirion-plan.jsonl"));
    assert.ok(written.includes("tirion-plan-sessions.json"));
    assert.ok(written.some((name) => name.endsWith(`${checkout.id}-omega-investigation.json`)));
    assert.ok(written.some((name) => name.endsWith(`${checkout.id}-omega-investigation-trace.json`)));
  });
});

test("concurrent run-directory scopes stay separate: an app investigation and a CLI-scoped writer never share a directory", async () => {
  await withSandbox(async ({ store, runs }) => {
    const { checkout } = await scenario(store);
    let release!: () => void;
    const gate = new Promise<void>((resolveGate) => {
      release = resolveGate;
    });
    let appDir = "";
    const started = await startIncidentInvestigation(store, checkout.id, {
      enabled: true,
      investigator: async () => {
        await gate;
        appDir = runsDir();
        throw new Error("stop after recording the scope");
      },
      now: () => NOW,
    });
    assert.equal(started.ok, true);
    if (!started.ok) return;
    const cliDir = await withRunsDir(join(runs, "cli-scope"), async () => {
      release();
      await new Promise((resolveTick) => setImmediate(resolveTick));
      return runsDir();
    });
    await started.done;
    assert.equal(appDir, join(runs, APP_INVESTIGATIONS_DIR));
    assert.equal(cliDir, join(runs, "cli-scope"));
  });
});
