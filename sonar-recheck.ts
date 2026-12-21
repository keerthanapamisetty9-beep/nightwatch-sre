import {
  SONAR_PROJECT_KEY,
  buildIssueSearchPath,
  buildProjectAnalysesPath,
  collectUnresolvedIssueSnapshot,
  parsePullRequestKey,
  readServerConfirmedPullRequest,
  sonarGet,
} from "./sonar-tools.js";

/**
 * - `passed`: the latest analysis is of the candidate commit, the gate for that exact analysis is OK, the issue
 *   snapshot is complete, and the original issue is gone.
 * - `pending`: Sonar has queued or running background work for the pull request.
 * - `failed`: Sonar's most recent background task failed or was cancelled.
 * - `missing`: Sonar has no analysis for the pull request.
 * - `stale`: the latest analysis is of a different commit (for example, the candidate has not been pushed).
 * - `gate_failed`, `issue_open`: the candidate's own analysis does not clear the finding or the gate.
 * - `incomplete`: the issue snapshot or a response was incomplete; nothing is concluded.
 */
export type SonarRecheckStatus = "passed" | "pending" | "failed" | "missing" | "stale" | "gate_failed" | "issue_open" | "incomplete";

export interface SonarRecheckResult {
  readonly status: SonarRecheckStatus;
  readonly reason: string;
  readonly pullRequest: string;
  readonly candidateRevision: string;
  readonly analysisId: string | null;
  readonly analysisRevision: string | null;
  readonly analysisDate: string | null;
  readonly qualityGate: string | null;
  readonly unresolvedIssueTotal: number | null;
  readonly originalIssueKey: string;
  readonly originalIssueResolved: boolean | null;
  readonly backgroundTask: { readonly pending: number; readonly lastStatus: string | null };
}

export type SonarGetJson = (path: string) => Promise<unknown>;

const GIT_SHA = /^[0-9a-f]{40}$/;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

export function buildCeComponentPath(pullRequest: string): string {
  return `/api/ce/component?component=${encodeURIComponent(SONAR_PROJECT_KEY)}&pullRequest=${encodeURIComponent(parsePullRequestKey(pullRequest))}`;
}

export function buildAnalysisGatePath(analysisId: string): string {
  return `/api/qualitygates/project_status?analysisId=${encodeURIComponent(analysisId)}`;
}

interface LatestAnalysis {
  readonly key: string;
  readonly revision: string | null;
  readonly date: string | null;
}

function readLatestAnalysis(data: unknown): LatestAnalysis | null {
  const analyses = asRecord(data)?.analyses;
  if (!Array.isArray(analyses)) {
    throw new Error("Sonar analyses response is missing analyses.");
  }
  const latest = asRecord(analyses[0]);
  if (!latest) {
    return null;
  }
  if (typeof latest.key !== "string" || latest.key.length === 0) {
    throw new Error("Sonar analysis is missing its key.");
  }
  return {
    key: latest.key,
    revision: typeof latest.revision === "string" && GIT_SHA.test(latest.revision) ? latest.revision : null,
    date: typeof latest.date === "string" ? latest.date : null,
  };
}

/**
 * Read-only check of whether SonarQube has analysed the exact candidate commit on the pull request and whether that
 * analysis clears the original finding and the quality gate. It never pushes, triggers, or changes an analysis.
 */
export async function checkCandidateSonar(
  input: { readonly pullRequest: string; readonly candidateRevision: string; readonly originalIssueKey: string },
  get: SonarGetJson = sonarGet,
): Promise<SonarRecheckResult> {
  const pullRequest = parsePullRequestKey(input.pullRequest);
  if (!GIT_SHA.test(input.candidateRevision)) {
    throw new Error("candidateRevision must be a 40-character commit SHA.");
  }
  const base = {
    pullRequest,
    candidateRevision: input.candidateRevision,
    originalIssueKey: input.originalIssueKey,
  };
  const result = (
    status: SonarRecheckStatus,
    reason: string,
    extra: Partial<Omit<SonarRecheckResult, "status" | "reason" | keyof typeof base>> = {},
  ): SonarRecheckResult => ({
    status,
    reason,
    ...base,
    analysisId: null,
    analysisRevision: null,
    analysisDate: null,
    qualityGate: null,
    unresolvedIssueTotal: null,
    originalIssueResolved: null,
    backgroundTask: { pending: 0, lastStatus: null },
    ...extra,
  });

  let backgroundTask: SonarRecheckResult["backgroundTask"];
  let latest: LatestAnalysis | null;
  try {
    const ce = asRecord(await get(buildCeComponentPath(pullRequest)));
    if (!ce || !Array.isArray(ce.queue)) {
      return result("incomplete", "Sonar background-task response is missing its queue.");
    }
    const current = asRecord(ce.current);
    backgroundTask = { pending: ce.queue.length, lastStatus: typeof current?.status === "string" ? current.status : null };
    if (ce.queue.length > 0) {
      return result("pending", "Sonar has queued or running analysis for this pull request.", { backgroundTask });
    }
    if (backgroundTask.lastStatus === "FAILED" || backgroundTask.lastStatus === "CANCELED") {
      return result("failed", `Sonar's most recent analysis task is ${backgroundTask.lastStatus}.`, { backgroundTask });
    }
    latest = readLatestAnalysis(await get(buildProjectAnalysesPath(pullRequest)));
  } catch (error) {
    return result("incomplete", `Sonar status could not be read: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (latest === null) {
    return result("missing", "Sonar has no analysis for this pull request.", { backgroundTask });
  }
  const analysis = { analysisId: latest.key, analysisRevision: latest.revision, analysisDate: latest.date, backgroundTask };
  if (latest.revision !== input.candidateRevision) {
    return result(
      "stale",
      `The latest Sonar analysis is of ${latest.revision ?? "an unknown revision"}, not the candidate ${input.candidateRevision}.`,
      analysis,
    );
  }

  let qualityGate: string;
  let issues: Awaited<ReturnType<typeof collectUnresolvedIssueSnapshot>>;
  try {
    const gate = asRecord(asRecord(await get(buildAnalysisGatePath(latest.key)))?.projectStatus);
    if (typeof gate?.status !== "string") {
      return result("incomplete", "The quality gate for the candidate analysis is missing.", analysis);
    }
    qualityGate = gate.status;
    issues = await collectUnresolvedIssueSnapshot(async (page, pageSize) => {
      const data = asRecord(await get(buildIssueSearchPath(page, pageSize, pullRequest))) ?? {};
      if (typeof data.total !== "number" || !Array.isArray(data.issues)) {
        throw new Error("an issue page is missing its total or issues.");
      }
      const confirmed = readServerConfirmedPullRequest(data);
      if (confirmed !== null && confirmed !== pullRequest) {
        throw new Error("Sonar returned issues for a different pull request.");
      }
      return data;
    });
    const after = readLatestAnalysis(await get(buildProjectAnalysesPath(pullRequest)));
    if (after?.key !== latest.key || after.revision !== latest.revision) {
      return result("stale", "A newer Sonar analysis arrived while the candidate was being checked.", analysis);
    }
  } catch (error) {
    return result("incomplete", `Sonar candidate results are incomplete: ${error instanceof Error ? error.message : String(error)}`, analysis);
  }

  const open = issues.issues.some((issue) => issue.key === input.originalIssueKey);
  const checked = { ...analysis, qualityGate, unresolvedIssueTotal: issues.total, originalIssueResolved: !open };
  if (open) {
    return result("issue_open", `Issue ${input.originalIssueKey} is still unresolved in the candidate analysis.`, checked);
  }
  if (qualityGate !== "OK") {
    return result("gate_failed", `The quality gate for the candidate analysis is ${qualityGate}.`, checked);
  }
  return result("passed", "The candidate commit's own analysis resolves the issue and passes the quality gate.", checked);
}
