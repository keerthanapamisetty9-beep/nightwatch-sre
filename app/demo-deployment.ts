import { compareCodeUnits } from "../compare.js";
import { fixedCheckoutDeploymentEvidence } from "./demo-evidence.js";
import { DEMO_TARGET_REPOSITORY, DEMO_TARGET_REVISIONS, DEMO_TARGET_VERSIONS, DEMO_TARGET_SERVICE } from "./demo-target.js";
import type { EvidenceItem, StoreData } from "./domain.js";
import { recordActivity, type NightWatchStore } from "./store.js";
import { latestDeployment } from "./targets.js";

/**
 * The one demo deployment an operator can record: checkout-api 1.42.0 -> 1.42.1. It only appends a labelled
 * demo deployment record and an activity event; nothing is deployed and existing records are never changed.
 */
export const DEMO_DEPLOYMENT = {
  service: DEMO_TARGET_SERVICE,
  fromVersion: DEMO_TARGET_VERSIONS.regression,
  toVersion: DEMO_TARGET_VERSIONS.fixed,
  summary: "Fixes the connection-release leak: the checkout route releases its database connection in a try/finally block.",
} as const;

const ALLOWED_FIELDS = new Set(["service", "version", "environment", "confirmed"]);

export interface DemoDeploymentStatus {
  readonly service: string;
  readonly currentVersion: string | null;
  readonly currentRevision: string | null;
  readonly currentEvidenceId: string | null;
  readonly fixedVersion: string;
  readonly fixedRevision: string;
  readonly summary: string;
  /** "available": the 1.42.0 -> 1.42.1 transition can be recorded. */
  readonly state: "available" | "recorded" | "unavailable";
  readonly reason: string | null;
}

export type DemoDeploymentResult =
  | { readonly ok: true; readonly recorded: boolean; readonly evidence: EvidenceItem; readonly status: DemoDeploymentStatus }
  | { readonly ok: false; readonly status: number; readonly error: string };

function deploymentField(item: EvidenceItem, field: string): string | null {
  const data = item.data;
  if (data === null || typeof data !== "object" || Array.isArray(data)) return null;
  const value = (data as Record<string, unknown>)[field];
  return typeof value === "string" ? value : null;
}

function existingFixedDeployment(data: Readonly<StoreData>): EvidenceItem | undefined {
  return data.evidence.find(
    (item) =>
      item.kind === "deployment" &&
      item.isDemo &&
      item.service === DEMO_DEPLOYMENT.service &&
      deploymentField(item, "repository") === DEMO_TARGET_REPOSITORY &&
      deploymentField(item, "revision") === DEMO_TARGET_REVISIONS.fixed,
  );
}

export function demoDeploymentStatus(data: Readonly<StoreData>): DemoDeploymentStatus {
  const current = latestDeployment(data, DEMO_DEPLOYMENT.service, true);
  const base = {
    service: DEMO_DEPLOYMENT.service,
    currentVersion: current ? deploymentField(current, "version") : null,
    currentRevision: current ? deploymentField(current, "revision") : null,
    currentEvidenceId: current?.id ?? null,
    fixedVersion: DEMO_DEPLOYMENT.toVersion,
    fixedRevision: DEMO_TARGET_REVISIONS.fixed,
    summary: DEMO_DEPLOYMENT.summary,
  };
  if (existingFixedDeployment(data)) return { ...base, state: "recorded", reason: null };
  if (data.evidence.some((item) => item.kind === "deployment" && item.service === DEMO_DEPLOYMENT.service && !item.isDemo)) {
    return { ...base, state: "unavailable", reason: `${DEMO_DEPLOYMENT.service} has live deployment evidence; demo deployments are not recorded alongside live data.` };
  }
  if (!current) {
    return { ...base, state: "unavailable", reason: `No demo deployment of ${DEMO_DEPLOYMENT.service} ${DEMO_DEPLOYMENT.fromVersion} is recorded. Generate the demo scenario first.` };
  }
  if (base.currentRevision !== DEMO_TARGET_REVISIONS.regression || current.provenance !== "demo-fixture") {
    return { ...base, state: "unavailable", reason: `The recorded demo deployment is not ${DEMO_DEPLOYMENT.fromVersion}; only ${DEMO_DEPLOYMENT.fromVersion} -> ${DEMO_DEPLOYMENT.toVersion} can be recorded.` };
  }
  return { ...base, state: "available", reason: null };
}

/** Validates the request strictly; the browser only names the transition and never supplies evidence content. */
function validate(body: unknown): string | null {
  if (body === null || typeof body !== "object" || Array.isArray(body)) return "request body must be a JSON object";
  const request = body as Record<string, unknown>;
  const unexpected = Object.keys(request).filter((key) => !ALLOWED_FIELDS.has(key));
  if (unexpected.length > 0) return `unexpected field(s): ${unexpected.sort(compareCodeUnits).join(", ")}`;
  if (request.environment !== undefined && request.environment !== "demo") return "only demo deployments can be recorded";
  if (request.service !== DEMO_DEPLOYMENT.service) return `service must be ${DEMO_DEPLOYMENT.service}`;
  if (request.version !== DEMO_DEPLOYMENT.toVersion) return `version must be ${DEMO_DEPLOYMENT.toVersion}`;
  if (request.confirmed !== true) return "the demo deployment must be explicitly confirmed";
  return null;
}

export async function recordDemoDeployment(
  store: NightWatchStore,
  body: unknown,
  now = new Date().toISOString(),
): Promise<DemoDeploymentResult> {
  const invalid = validate(body);
  if (invalid) return { ok: false, status: 400, error: invalid };

  const preview = demoDeploymentStatus(store.read());
  const already = existingFixedDeployment(store.read());
  if (already) return { ok: true, recorded: false, evidence: already, status: preview };
  if (preview.state !== "available") return { ok: false, status: 409, error: preview.reason ?? "demo deployment is unavailable" };

  const outcome = await store.mutate((data): DemoDeploymentResult => {
    const raced = existingFixedDeployment(data);
    if (raced) return { ok: true, recorded: false, evidence: raced, status: demoDeploymentStatus(data) };
    const status = demoDeploymentStatus(data);
    if (status.state !== "available") return { ok: false, status: 409, error: status.reason ?? "demo deployment is unavailable" };
    const evidence = fixedCheckoutDeploymentEvidence(now);
    if (data.evidence.some((item) => item.id === evidence.id)) {
      return { ok: false, status: 409, error: `evidence ${evidence.id} already exists` };
    }
    data.evidence.push(evidence);
    const service = data.services.find((entry) => entry.name === DEMO_DEPLOYMENT.service && entry.isDemo);
    recordActivity(data, {
      at: now,
      category: "evidence",
      source: "operator",
      message: `[DEMO] Recorded demo deployment event ${DEMO_DEPLOYMENT.service} ${DEMO_DEPLOYMENT.fromVersion} -> ${DEMO_DEPLOYMENT.toVersion} (${evidence.id}). No software was deployed; existing incidents and investigations are unchanged.`,
      serviceId: service?.id ?? null,
      isDemo: true,
    });
    return { ok: true, recorded: true, evidence, status: demoDeploymentStatus(data) };
  });
  return outcome;
}
