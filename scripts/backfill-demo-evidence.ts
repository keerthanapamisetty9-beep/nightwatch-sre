/**
 * One-off backfill: attaches the demo checkout-scenario evidence that the original
 * scenario generation (2026-12-18T13:44:16.330Z) predates.
 *
 * Usage (from the repository root, with the NightWatch app STOPPED):
 *   npx tsx scripts/backfill-demo-evidence.ts            # dry run: reports the plan, writes nothing
 *   npx tsx scripts/backfill-demo-evidence.ts --apply    # backup, then write and validate
 *
 * The app keeps the store in memory and rewrites the whole file on its next mutation,
 * so running this while the app is up would be silently undone.
 */
import { deepStrictEqual } from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { basename, dirname, join } from "node:path";
import { checkoutScenarioEvidence } from "../app/demo-evidence.js";
import type { ActivityEvent, StoreData } from "../app/domain.js";
import { DEFAULT_STORE_PATH, NightWatchStore, recordActivity } from "../app/store.js";

const SCENARIO_TIMESTAMP = "2026-12-18T13:44:16.330Z";
const EXPECTED_EVIDENCE_IDS = [
  "DEMO-EVD-20261218134416-deploy",
  "DEMO-EVD-20261218134416-logs-checkout",
  "DEMO-EVD-20261218134416-logs-orders-db",
  "DEMO-EVD-20261218134416-metrics-checkout",
  "DEMO-EVD-20261218134416-metrics-orders-db",
] as const;
/** Mirrors MAX_ACTIVITY in app/store.ts; above it, mutate() trims the oldest activity entries. */
const MAX_ACTIVITY = 5000;

const sha256 = (bytes: Buffer): string => createHash("sha256").update(bytes).digest("hex");

function counts(data: Readonly<StoreData>) {
  return {
    incidents: data.incidents.length,
    rawEvents: data.rawEvents.length,
    investigations: data.investigations.length,
    activity: data.activity.length,
    evidence: data.evidence.length,
    demoEvidence: data.evidence.filter((item) => item.isDemo).length,
    services: data.services.length,
    reports: data.reports.length,
  };
}

function ids(data: Readonly<StoreData>) {
  return {
    incidents: data.incidents.map((entry) => `${entry.id}:${entry.status}:${entry.investigationStatus}`),
    investigations: data.investigations.map((entry) => `${entry.id}:${entry.incidentId}:${entry.status}`),
    rawEvents: data.rawEvents.map((entry) => entry.id),
    evidence: data.evidence.map((entry) => entry.id),
  };
}

function fail(message: string): never {
  throw new Error(message);
}

/** Binds the app's loopback port briefly; EADDRINUSE means NightWatch (or something else) is still running. */
function assertAppStopped(port: number): Promise<void> {
  return new Promise((resolvePort, rejectPort) => {
    const probe = createServer();
    probe.once("error", (error: NodeJS.ErrnoException) =>
      rejectPort(new Error(error.code === "EADDRINUSE" ? `Port ${port} is in use; stop the NightWatch app before --apply.` : error.message)),
    );
    probe.listen(port, "127.0.0.1", () => probe.close(() => resolvePort()));
  });
}

async function main(): Promise<void> {
  const apply = process.argv.includes("--apply");
  const unknown = process.argv.slice(2).filter((arg) => arg !== "--apply");
  if (unknown.length > 0) fail(`Unknown arguments: ${unknown.join(" ")}. Only --apply is accepted.`);

  const storePath = DEFAULT_STORE_PATH;
  if (!existsSync(storePath)) fail(`Store not found at ${storePath}. Run from the NightWatch repository root.`);

  const originalBytes = readFileSync(storePath);
  const originalHash = sha256(originalBytes);
  const originalParsed = JSON.parse(originalBytes.toString("utf8")) as StoreData;

  const store = new NightWatchStore(storePath);
  const before: StoreData = structuredClone(store.read()) as StoreData;
  deepStrictEqual(before, originalParsed, "Loaded store differs from the file on disk (missing top-level fields?); refusing to continue.");

  // No-op: any demo evidence at all means this backfill (or a newer scenario) already ran.
  if (before.evidence.some((item) => item.isDemo)) {
    console.log(JSON.stringify({ action: "noop", reason: "Demo evidence already exists; the store was not modified.", storePath, storeSha256: originalHash, counts: counts(before), ids: ids(before) }, null, 2));
    return;
  }

  const items = checkoutScenarioEvidence(SCENARIO_TIMESTAMP);
  const newIds = items.map((item) => item.id);
  deepStrictEqual(newIds, [...EXPECTED_EVIDENCE_IDS], "Fixture evidence IDs differ from the reviewed IDs.");
  if (new Set(newIds).size !== newIds.length) fail("Fixture evidence IDs are not unique.");
  const existingIds = new Set(before.evidence.map((item) => item.id));
  const collisions = newIds.filter((id) => existingIds.has(id));
  if (collisions.length > 0) fail(`Evidence IDs already exist in the store: ${collisions.join(", ")}`);
  for (const item of items) {
    if (!item.isDemo || item.provenance !== "demo-fixture" || item.environment !== "demo" || !item.summary.startsWith("DEMO")) {
      fail(`Fixture item ${item.id} is not labelled as demo data.`);
    }
  }
  if (before.activity.length + 1 > MAX_ACTIVITY) fail("Adding one activity entry would trigger activity trimming; refusing.");

  const plan = {
    storePath,
    storeSha256: originalHash,
    scenarioTimestamp: SCENARIO_TIMESTAMP,
    addEvidence: items.map((item) => ({ id: item.id, kind: item.kind, service: item.service, observedAt: item.observedAt })),
    addActivityEntries: 1,
    countsBefore: counts(before),
  };
  if (!apply) {
    console.log(JSON.stringify({ action: "dry-run", note: "Nothing was written. Stop the app, then re-run with --apply.", ...plan }, null, 2));
    return;
  }

  await assertAppStopped(Number.parseInt(process.env.NIGHTWATCH_PORT ?? "", 10) || 4317);

  // Collision-safe backup: exclusive create never overwrites an existing file.
  const backupDir = join(dirname(storePath), "backups");
  mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const backupPath = join(backupDir, `${basename(storePath)}.${stamp}.pre-evidence-backfill.bak`);
  writeFileSync(backupPath, originalBytes, { flag: "wx", mode: 0o600 });
  if (sha256(readFileSync(backupPath)) !== originalHash) fail(`Backup verification failed at ${backupPath}; store not modified.`);

  // Refuse if anything (e.g. a running app) rewrote the store since this script loaded it.
  if (sha256(readFileSync(storePath)) !== originalHash) fail("The store changed on disk after it was loaded (is the app running?); store not modified.");

  const at = new Date().toISOString();
  const added: ActivityEvent = await store.mutate((data) => {
    data.evidence.push(...items);
    return recordActivity(data, {
      at,
      category: "evidence",
      source: "demo",
      message: `[DEMO] Backfilled ${items.length} labelled demo evidence items (deployment, logs, metric series) for the checkout scenario generated at ${SCENARIO_TIMESTAMP}; no alerts, incidents, or investigations were changed`,
      isDemo: true,
    });
  });

  // Validate: the reloaded file must equal the original store plus exactly the appended items.
  const expected: StoreData = structuredClone(before);
  expected.evidence.push(...items);
  expected.activity.push(added);
  const reloaded = JSON.parse(readFileSync(storePath, "utf8")) as StoreData;
  try {
    deepStrictEqual(reloaded, expected);
    deepStrictEqual(new NightWatchStore(storePath).read(), reloaded);
  } catch (error) {
    fail(`Post-write validation failed; restore with: cp "${backupPath}" "${storePath}" (app stopped). ${error instanceof Error ? error.message : String(error)}`);
  }

  console.log(
    JSON.stringify(
      {
        action: "backfilled",
        ...plan,
        backupPath,
        backupSha256: originalHash,
        storeSha256After: sha256(readFileSync(storePath)),
        addedActivityId: added.id,
        countsAfter: counts(reloaded),
        idsBefore: ids(before),
        idsAfter: ids(reloaded),
      },
      null,
      2,
    ),
  );
}

main().catch((error: unknown) => {
  console.error(`Backfill aborted: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
