import type { EvidenceItem, Incident, StoreData } from "./domain.js";
import { DEMO_TARGET_REPOSITORY, DEMO_TARGET_REVISIONS, ensureDemoTargetRepo, type DemoTargetRepo } from "./demo-target.js";

export interface InvestigationTarget {
  readonly service: string;
  readonly repository: string;
  readonly repoPath: string;
  readonly revision: string;
  readonly previousRevision: string | null;
  readonly provenance: "demo-fixture";
  readonly isDemo: boolean;
  readonly deploymentEvidenceId: string;
}

export type TargetResolution =
  | { readonly ok: true; readonly target: InvestigationTarget }
  | { readonly ok: false; readonly reason: string };

export interface TargetDeps {
  readonly ensureDemoRepo?: () => Promise<DemoTargetRepo>;
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function sha(value: unknown): string | null {
  return typeof value === "string" && /^[0-9a-f]{40}$/.test(value) ? value : null;
}

/** The most recent deployment evidence for a service, never mixing demo and live data. */
export function latestDeployment(data: Readonly<StoreData>, service: string, isDemo: boolean): EvidenceItem | undefined {
  return data.evidence
    .filter((item) => item.kind === "deployment" && item.service === service && item.isDemo === isDemo)
    .sort((a, b) => b.observedAt.localeCompare(a.observedAt))[0];
}

/**
 * Resolves the repository and exact revision that deployment evidence says is running for a service.
 * There is deliberately no fallback: without registered evidence, code analysis is unavailable rather than
 * pointed at the NightWatch repository.
 */
export async function resolveInvestigationTarget(
  data: Readonly<StoreData>,
  incident: Incident,
  service: string,
  deps: TargetDeps = {},
): Promise<TargetResolution> {
  const deployment = latestDeployment(data, service, incident.isDemo);
  if (!deployment) {
    return { ok: false, reason: `No deployment evidence identifies a repository and revision for service ${service}.` };
  }
  const details = record(deployment.data);
  const repository = typeof details.repository === "string" ? details.repository : "";
  const revision = sha(details.revision);
  if (!repository || !revision) {
    return { ok: false, reason: `Deployment evidence ${deployment.id} does not name a repository and a full commit revision.` };
  }
  if (repository !== DEMO_TARGET_REPOSITORY || !deployment.isDemo || deployment.provenance !== "demo-fixture") {
    return {
      ok: false,
      reason: `Repository ${repository} is not registered for local code analysis. NightWatch will not substitute its own repository.`,
    };
  }
  const known = Object.values(DEMO_TARGET_REVISIONS) as string[];
  if (!known.includes(revision)) {
    return { ok: false, reason: `Deployment evidence ${deployment.id} names revision ${revision}, which is not in the demo repository.` };
  }
  const repo = await (deps.ensureDemoRepo ?? ensureDemoTargetRepo)();
  const previous = sha(details.previousRevision);
  return {
    ok: true,
    target: {
      service,
      repository,
      repoPath: repo.path,
      revision,
      previousRevision: previous && known.includes(previous) ? previous : null,
      provenance: "demo-fixture",
      isDemo: true,
      deploymentEvidenceId: deployment.id,
    },
  };
}
