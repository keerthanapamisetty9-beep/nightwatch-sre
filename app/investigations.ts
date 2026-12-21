import { readdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { runsDir, withRunsDir } from "../run-paths.js";
import { CORRELATION_RULE, correlate } from "./correlation.js";
import { INVESTIGATION_DEADLINE_MS, InvestigationDeadlineError, settleBy } from "./deadline.js";
import type { Investigation, StoreData, TirionAnalysis } from "./domain.js";
import { INVESTIGATIONS_FLAG, investigationsEnabled } from "./feature-flags.js";
import { applySignals } from "./ingest.js";
import {
  OmegaInvestigationError,
  runOmegaInvestigation,
  type OmegaInvestigationResult,
  type OmegaInvestigatorOptions,
} from "./omega-investigator.js";
import { scrubText } from "./scrub.js";
import { recordActivity, type NightWatchStore } from "./store.js";

export { scrubText };

const SAFETY_NOTE =
  "Plan-only. NightWatch never applies fixes, deploys, merges, or runs remediation. Any change requires human authorization.";

function scrubList(values: unknown): string[] {
  return Array.isArray(values) ? values.filter((entry): entry is string => typeof entry === "string").map(scrubText) : [];
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function str(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function readJsonLines(path: string): Record<string, unknown>[] {
  const lines: Record<string, unknown>[] = [];
  for (const line of readFileSync(path, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const record = asRecord(JSON.parse(line) as unknown);
      if (record) lines.push(record);
    } catch {
      // Ignore a malformed line; the rest of the evidence file is still usable.
    }
  }
  return lines;
}

function baseInvestigation(id: string, sourceRef: string | null, startedAt: string): Investigation {
  return {
    id,
    incidentId: null,
    kind: "code-quality",
    origin: "imported-run",
    status: "completed",
    startedAt,
    endedAt: null,
    title: "SonarCloud code-quality investigation",
    observedFacts: [],
    correlatedIncidentIds: [],
    affectedServices: [],
    assessedSeverity: null,
    hypothesis: null,
    supportingEvidence: [],
    recommendations: [],
    validationSteps: [],
    relevantFiles: [],
    unverifiedAssumptions: [],
    confidence: null,
    safety: { planOnly: true, applyAuthorized: false, note: SAFETY_NOTE },
    omega: { state: "not_started", detail: "" },
    tirion: { state: "not_started", detail: "", sessionId: null },
    timeline: [],
    error: null,
    sourceRef,
    isDemo: false,
  };
}

function importCompletedRun(data: StoreData, file: string, lines: Record<string, unknown>[], now: string): Investigation | null {
  const record = [...lines].reverse().find((line) => typeof line.status === "string");
  if (!record) return null;
  const ref = basename(file);
  const startedAt = str(record.startedAt) ?? str(record.ts) ?? now;
  const investigation = baseInvestigation(`RUN-${ref.replace(/-investigation\.jsonl$/, "")}`, ref, startedAt);
  investigation.endedAt = str(record.endedAt);
  const gate = asRecord(record.qualityGate);
  const requested = asRecord(record.requestedContext);
  const finding = asRecord(record.selectedFinding);
  const tirion = asRecord(record.tirion);
  const result = asRecord(record.investigation);
  const scope = str(requested?.scope) === "pullRequest" ? `pull request #${str(requested?.pullRequest) ?? "?"}` : "main branch";

  investigation.title = finding
    ? `SonarCloud ${str(finding.rule) ?? "finding"} on ${scope}`
    : `SonarCloud monitoring check on ${scope}`;
  investigation.observedFacts = [
    `Sonar scope: ${scope}.`,
    `Quality gate status: ${str(gate?.qualityGate) ?? "unknown"}.`,
    `Unresolved issues reported: ${typeof record.issueTotal === "number" ? record.issueTotal : "unknown"}.`,
    ...(finding
      ? [
          `Selected finding ${str(finding.key) ?? ""} (${str(finding.rule) ?? "rule unknown"}, ${str(finding.severity) ?? "?"} ${str(finding.type) ?? ""}) at ${scrubText(str(finding.component) ?? "unknown")}${typeof finding.line === "number" ? `:${finding.line}` : ""}.`,
          `Sonar message: ${scrubText(str(finding.message) ?? "")}`,
        ]
      : ["No actionable finding was selected."]),
    ...(str(record.analyzedRevision) ? [`Analyzed revision: ${str(record.analyzedRevision)}.`] : []),
    ...(str(record.worktreeHead) ? [`Detached worktree HEAD verified: ${str(record.worktreeHead)}.`] : []),
    `Development checkout unchanged: ${record.checkoutUnchanged === true ? "yes" : "not confirmed"}.`,
    ...(record.recoveryUsed === true ? ["Monitor used stream-interruption recovery; the model answer was incomplete."] : []),
  ];
  investigation.supportingEvidence = [
    `Investigation evidence: ${ref}`,
    ...(str(record.reportPath) ? [`Investigation report: ${basename(str(record.reportPath)!)}`] : []),
    ...(str(record.monitorEvidencePath) ? [`Monitor evidence: ${basename(str(record.monitorEvidencePath)!)}`] : []),
    ...(str(tirion?.evidencePath) ? [`Tirion evidence: ${basename(str(tirion?.evidencePath)!)}`] : []),
  ];
  investigation.omega = {
    state: "completed",
    detail: `Omega monitor run ${str(record.monitorRunId) ?? "unknown"} collected the SonarCloud quality gate and issues; the Omega subagent supervisor ran Tirion.`,
  };
  if (tirion && result) {
    investigation.tirion = {
      state: "completed",
      detail: "Tirion plan-only run completed and its result passed NightWatch validation.",
      sessionId: str(tirion.sessionId),
    };
    investigation.hypothesis = scrubText(str(result.reasoning) ?? "");
    investigation.recommendations = str(result.proposedFix) ? [scrubText(str(result.proposedFix)!)] : [];
    investigation.validationSteps = scrubList(result.validationSteps);
    investigation.relevantFiles = scrubList(result.relevantFiles);
    investigation.unverifiedAssumptions = [
      "Tirion's reasoning is a model-generated hypothesis; it has not been confirmed by a human.",
      "The proposed fix has not been applied or tested.",
    ];
  } else {
    investigation.tirion = {
      state: "not_applicable",
      detail: "No Tirion run was needed because no actionable finding was selected.",
      sessionId: null,
    };
  }
  investigation.timeline = [
    { at: startedAt, message: "Investigation started" },
    ...(investigation.endedAt ? [{ at: investigation.endedAt, message: `Investigation ${str(record.status) ?? "finished"}` }] : []),
  ];

  if (finding && str(finding.key) && str(finding.rule) && str(finding.message)) {
    const outcome = applySignals(
      data,
      [
        {
          title: `${str(finding.rule)}: ${str(finding.message)}`.slice(0, 200),
          description: `SonarCloud code-quality finding (not a production outage). ${scrubText(str(finding.message)!)}`,
          source: "sonarcloud",
          category: "code-quality",
          severity: str(finding.severity) === "BLOCKER" ? "high" : str(finding.severity) === "MINOR" || str(finding.severity) === "INFO" ? "info" : "warning",
          serviceName: "code:nightwatch-sre",
          environment: str(requested?.scope) === "pullRequest" ? `pr-${str(requested?.pullRequest) ?? "?"}` : "main",
          alertKey: `sonar:${str(finding.key)}`,
          state: "firing",
          occurredAt: startedAt,
          labels: {
            rule: str(finding.rule)!,
            issueKey: str(finding.key)!,
            ...(str(finding.component) ? { component: scrubText(str(finding.component)!) } : {}),
          },
          metrics: [],
          isDemo: false,
        },
      ],
      { source: "sonarcloud", payload: { importedFrom: ref, finding }, now },
    );
    const incidentId = outcome.results[0]?.incidentId;
    const incident = data.incidents.find((entry) => entry.id === incidentId);
    if (incident) {
      investigation.incidentId = incident.id;
      investigation.affectedServices = [incident.service];
      investigation.correlatedIncidentIds = [incident.id];
      incident.investigationIds.push(investigation.id);
      incident.investigationStatus = "completed";
      incident.evidenceRefs.push(ref);
    }
  }
  return investigation;
}

function importFailedRun(file: string, lines: Record<string, unknown>[], now: string): Investigation | null {
  const record = lines.find((line) => line.event === "investigation.failed");
  if (!record) return null;
  const ref = basename(file);
  const startedAt = str(record.startedAt) ?? str(record.ts) ?? now;
  const investigation = baseInvestigation(`RUN-${ref.replace(/-investigation-failed\.jsonl$/, "")}`, ref, startedAt);
  investigation.status = "failed";
  investigation.endedAt = str(record.endedAt) ?? str(record.ts);
  investigation.title = "SonarCloud investigation run (failed)";
  investigation.error = scrubText(str(record.reason) ?? "Unknown failure");
  investigation.observedFacts = ["The investigation failed closed before producing a validated result."];
  investigation.supportingEvidence = [`Failure evidence: ${ref}`];
  investigation.omega = { state: "failed", detail: "The run stopped before a validated investigation was produced." };
  investigation.tirion = { state: "not_started", detail: "No validated Tirion result was recorded.", sessionId: null };
  investigation.timeline = [
    { at: startedAt, message: "Investigation started" },
    { at: investigation.endedAt ?? startedAt, message: "Investigation failed closed" },
  ];
  return investigation;
}

/** Imports existing CLI investigation evidence from `runs/`. Idempotent per evidence file. */
export async function importRunEvidence(
  store: NightWatchStore,
  runsDir = resolve("runs"),
  now = new Date().toISOString(),
): Promise<{ imported: number }> {
  let files: string[];
  try {
    files = readdirSync(runsDir)
      .filter((name) => /^\d{4}-.*-investigation(-failed)?\.jsonl$/.test(name))
      .sort()
      .slice(-60);
  } catch {
    return { imported: 0 };
  }
  const known = new Set(store.read().investigations.map((entry) => entry.sourceRef).filter(Boolean));
  const pending = files.filter((name) => !known.has(name));
  if (pending.length === 0) {
    return { imported: 0 };
  }
  return store.mutate((data) => {
    let imported = 0;
    for (const name of pending) {
      const path = join(runsDir, name);
      let lines: Record<string, unknown>[];
      try {
        lines = readJsonLines(path);
      } catch {
        continue;
      }
      const investigation = name.endsWith("-failed.jsonl")
        ? importFailedRun(path, lines, now)
        : importCompletedRun(data, path, lines, now);
      if (!investigation || data.investigations.some((entry) => entry.id === investigation.id)) continue;
      data.investigations.push(investigation);
      recordActivity(data, {
        at: investigation.endedAt ?? investigation.startedAt,
        category: investigation.status === "failed" ? "failure" : "evidence",
        source: "nightwatch-cli",
        message:
          investigation.status === "failed"
            ? `Recorded failed CLI investigation ${investigation.id}`
            : `Imported CLI investigation ${investigation.id}: ${investigation.title}`,
        incidentId: investigation.incidentId,
        investigationId: investigation.id,
      });
      imported += 1;
    }
    return { imported };
  });
}

/** Runs a model-driven investigation of one incident; the default is the Omega investigator. */
export type InvestigationRunner = (
  store: NightWatchStore,
  incidentId: string,
  context: { readonly signal: AbortSignal },
) => Promise<OmegaInvestigationResult>;

/**
 * App-triggered runs write all artifacts (Omega evidence and traces, Tirion results, Tirion's
 * `latest-*` pointer and session state) under this subdirectory of the runs directory, so they
 * never replace the CLI's shared pointers and are never imported as CLI run evidence.
 */
export const APP_INVESTIGATIONS_DIR = "app-investigations";

/** How long a run that ignores the deadline signal may keep going before NightWatch gives up on it. */
const DEADLINE_GRACE_MS = 5_000;

let agentRunActive = false;

/** Whether a model-driven investigation is in flight in this process (only one may run at a time). */
export function agentInvestigationActive(): boolean {
  return agentRunActive;
}

function tirionStage(tirion: TirionAnalysis | null, notRequestedDetail: string): Investigation["tirion"] {
  if (!tirion) return { state: "not_applicable", detail: notRequestedDetail, sessionId: null };
  const target = `${tirion.target.repository}@${tirion.target.revision.slice(0, 12)}${tirion.target.isDemo ? " (demo fixture)" : ""}`;
  return tirion.status === "completed"
    ? { state: "completed", detail: `Omega requested plan-only code analysis of ${target}; Tirion completed and its result passed validation.`, sessionId: tirion.sessionId }
    : { state: "failed", detail: `Omega requested code analysis of ${target}, but Tirion failed: ${tirion.error ?? "unknown error"}`, sessionId: null };
}

function evidenceRef(path: string | null | undefined, label: string): string[] {
  return path ? [`${label}: ${basename(path)}`] : [];
}

export async function startIncidentInvestigation(
  store: NightWatchStore,
  incidentId: string,
  options: {
    readonly enabled?: boolean;
    readonly investigator?: InvestigationRunner;
    readonly investigatorOptions?: OmegaInvestigatorOptions;
    readonly now?: () => string;
    readonly deadlineMs?: number;
    readonly deadlineGraceMs?: number;
    /** Where app-triggered artifacts go; defaults to `<runs dir>/app-investigations`. */
    readonly artifactsDir?: string;
    /** Who asked: an operator through the API, or the autopilot. Only changes what the record says. */
    readonly requestedBy?: "operator" | "autopilot";
  } = {},
): Promise<{ ok: true; investigation: Investigation; done: Promise<void> } | { ok: false; status: number; error: string }> {
  const now = options.now ?? (() => new Date().toISOString());
  const requestedBy = options.requestedBy ?? "operator";
  const enabled = options.enabled ?? investigationsEnabled();
  const incident = store.read().incidents.find((entry) => entry.id === incidentId);
  if (!incident) {
    return { ok: false, status: 404, error: "incident not found" };
  }
  if (incident.investigationStatus === "running") {
    return { ok: false, status: 409, error: "an investigation is already running for this incident" };
  }
  if (enabled && agentRunActive) {
    return { ok: false, status: 409, error: "another agent investigation is already running; try again when it finishes" };
  }
  if (enabled) agentRunActive = true;
  const startedAt = now();
  const { related, facts, severity, services } = correlate(store.read(), incident);
  const investigation = await store.mutate((data) => {
    data.sequence.investigation += 1;
    const id = `INV-${String(data.sequence.investigation).padStart(4, "0")}`;
    const record: Investigation = {
      ...baseInvestigation(id, null, startedAt),
      incidentId: incident.id,
      kind: incident.category === "code-quality" ? "code-quality" : "incident",
      origin: "nightwatch-app",
      status: enabled ? "running" : "completed",
      endedAt: enabled ? null : startedAt,
      title: `Investigation of ${incident.id}: ${incident.title}`,
      observedFacts: facts,
      correlatedIncidentIds: related.map((entry) => entry.id),
      affectedServices: services,
      assessedSeverity: severity,
      supportingEvidence: [
        `Incident record ${incident.id} with ${incident.rawEventIds.length} raw event(s).`,
        ...related.map((entry) => `Related incident ${entry.id}: ${entry.title}`),
      ],
      omega: enabled
        ? { state: "running", detail: "Omega is investigating with read-only evidence tools and a hosted model." }
        : { state: "disabled", detail: `Agent investigations are disabled. Set ${INVESTIGATIONS_FLAG}=1 on the server to allow Omega's model-driven investigation.` },
      tirion: enabled
        ? { state: "not_started", detail: "Waiting for Omega to decide whether code-level analysis is needed.", sessionId: null }
        : { state: "disabled", detail: "Tirion was not started because agent investigations are disabled.", sessionId: null },
      unverifiedAssumptions: [
        "Correlation is rule-based (same service or within one hour); related incidents may be coincidental.",
      ],
      timeline: [
        {
          at: startedAt,
          message: requestedBy === "autopilot" ? "Investigation started automatically by the NightWatch autopilot" : "Investigation requested by operator",
        },
        { at: startedAt, message: `Rule-based correlation found ${related.length} related incident(s); rule-based severity assessment: ${severity}` },
        ...(enabled
          ? [{ at: startedAt, message: "Omega model-driven investigation started" }]
          : [{ at: startedAt, message: "Agent investigations disabled; rule-based correlation only" }]),
      ],
      isDemo: incident.isDemo,
      correlation: {
        method: "rule-based",
        rule: CORRELATION_RULE,
        facts,
        relatedIncidentIds: related.map((entry) => entry.id),
        assessedSeverity: severity,
      },
      omegaAnalysis: null,
      tirionAnalysis: null,
      unavailableEvidence: [],
    };
    data.investigations.push(record);
    const target = data.incidents.find((entry) => entry.id === incident.id)!;
    target.investigationIds.push(id);
    target.investigationStatus = enabled ? "running" : "completed";
    target.lastUpdatedAt = startedAt;
    const demoTag = target.isDemo ? "[DEMO] " : "";
    if (target.status === "open" || target.status === "acknowledged") {
      const previous = target.status;
      target.status = "investigating";
      recordActivity(data, {
        at: startedAt,
        category: "status",
        source: "nightwatch",
        message: `${demoTag}${target.id} status changed from ${previous} to investigating`,
        incidentId: target.id,
        serviceId: target.service,
        isDemo: target.isDemo,
      });
    }
    recordActivity(data, {
      at: startedAt,
      category: "investigation",
      source: "nightwatch",
      message: `${demoTag}Investigation ${id} ${requestedBy === "autopilot" ? "started automatically" : "started"} for ${target.id}${enabled ? " (Omega model-driven investigation)" : " (rule-based correlation only; agent investigations disabled)"}`,
      incidentId: target.id,
      serviceId: target.service,
      investigationId: id,
      isDemo: target.isDemo,
    });
    if (!enabled) {
      recordActivity(data, {
        at: startedAt,
        category: "investigation",
        source: "nightwatch",
        message: `${demoTag}Investigation ${id} completed with rule-based correlation only`,
        incidentId: target.id,
        serviceId: target.service,
        investigationId: id,
        isDemo: target.isDemo,
      });
    }
    return structuredClone(record);
  }).catch((error: unknown) => {
    if (enabled) agentRunActive = false;
    throw error;
  });

  if (!enabled) {
    return { ok: true, investigation, done: Promise.resolve() };
  }

  const investigator: InvestigationRunner =
    options.investigator ??
    ((targetStore, targetId, { signal }) => runOmegaInvestigation(targetStore, targetId, { ...options.investigatorOptions, signal }));
  const deadlineMs = options.deadlineMs ?? INVESTIGATION_DEADLINE_MS;
  const artifactsDir = options.artifactsDir ?? join(runsDir(), APP_INVESTIGATIONS_DIR);
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(new InvestigationDeadlineError(deadlineMs)), deadlineMs);
  const done = (async () => {
    try {
      const result = await withRunsDir(artifactsDir, () =>
        settleBy(investigator(store, incident.id, { signal: controller.signal }), controller.signal, options.deadlineGraceMs ?? DEADLINE_GRACE_MS),
      );
      const finishedAt = now();
      await store.mutate((data) => {
        const record = data.investigations.find((entry) => entry.id === investigation.id)!;
        const analysis = result.analysis;
        const top = analysis.hypotheses[0]!;
        record.status = "completed";
        record.endedAt = finishedAt;
        record.omegaAnalysis = analysis;
        record.tirionAnalysis = result.tirion;
        record.unavailableEvidence = result.unavailableEvidence;
        record.hypothesis = top.statement;
        record.confidence = top.confidence;
        record.recommendations = analysis.recommendations.map((entry) => entry.action);
        record.validationSteps = analysis.validationSteps;
        record.relevantFiles = result.tirion?.relevantFiles ?? [];
        record.supportingEvidence.push(
          ...evidenceRef(analysis.evidencePath, "Omega evidence"),
          ...evidenceRef(result.tirion?.evidencePath, "Tirion evidence"),
        );
        record.unverifiedAssumptions.push(
          "Omega's hypotheses are model-generated and have not been confirmed by a human.",
          "Recommendations have not been applied or tested; any change requires human approval.",
          ...(result.tirion?.status === "completed" ? ["Tirion's code analysis is model-generated and plan-only; it changed nothing."] : []),
          ...(incident.isDemo ? ["All evidence for this investigation is labelled demo fixture data, not production telemetry."] : []),
        );
        record.omega = {
          state: "completed",
          detail: `Omega (${analysis.model}) made ${analysis.toolsCalled.length} tool call(s) and returned findings that passed NightWatch validation.`,
        };
        record.tirion = tirionStage(result.tirion, `Omega did not request code-level analysis: ${analysis.codeInvestigation.reason}`);
        record.timeline.push(
          { at: finishedAt, message: `Omega used tools: ${[...new Set(analysis.toolsCalled)].join(", ") || "none"}` },
          ...(result.tirion ? [{ at: finishedAt, message: `Tirion code analysis ${result.tirion.status}` }] : []),
          { at: finishedAt, message: "Omega investigation completed; model-generated findings recorded" },
        );
        const target = data.incidents.find((entry) => entry.id === incident.id);
        if (target) {
          target.investigationStatus = "completed";
          target.lastUpdatedAt = finishedAt;
        }
        recordActivity(data, {
          at: finishedAt,
          category: "investigation",
          source: "omega",
          message: `${incident.isDemo ? "[DEMO] " : ""}Investigation ${investigation.id} completed for ${incident.id}${result.tirion ? ` (Tirion ${result.tirion.status})` : ""}`,
          incidentId: incident.id,
          serviceId: incident.service,
          investigationId: investigation.id,
          isDemo: incident.isDemo,
        });
      });
    } catch (error) {
      const finishedAt = now();
      const reason = scrubText(error instanceof Error ? error.message : String(error));
      const tirion = error instanceof OmegaInvestigationError ? error.tirion : null;
      const unavailable = error instanceof OmegaInvestigationError ? error.unavailableEvidence : [];
      await recordFailure(store, investigation.id, incident, finishedAt, reason, tirion, unavailable).catch((storeError: unknown) => {
        console.error(`NightWatch could not record the failure of ${investigation.id}: ${scrubText(String(storeError))}`);
      });
    } finally {
      clearTimeout(deadline);
      agentRunActive = false;
    }
  })();
  return { ok: true, investigation, done };
}

function recordFailure(
  store: NightWatchStore,
  investigationId: string,
  incident: { readonly id: string; readonly isDemo: boolean; readonly service: string },
  finishedAt: string,
  reason: string,
  tirion: TirionAnalysis | null,
  unavailable: OmegaInvestigationResult["unavailableEvidence"],
): Promise<void> {
  return store.mutate((data) => {
    const record = data.investigations.find((entry) => entry.id === investigationId)!;
    record.status = "failed";
    record.endedAt = finishedAt;
    record.error = reason;
    record.tirionAnalysis = tirion;
    record.unavailableEvidence = unavailable;
    record.omega = { state: "failed", detail: `Omega did not produce validated findings: ${reason}` };
    record.tirion = tirionStage(tirion, "Tirion was not called before the investigation stopped.");
    record.timeline.push({ at: finishedAt, message: `Investigation failed: ${reason}` });
    const target = data.incidents.find((entry) => entry.id === incident.id);
    if (target) {
      target.investigationStatus = "failed";
      target.lastUpdatedAt = finishedAt;
    }
    recordActivity(data, {
      at: finishedAt,
      category: "failure",
      source: "omega",
      message: `${incident.isDemo ? "[DEMO] " : ""}Investigation ${investigationId} failed: ${reason.slice(0, 200)}`,
      incidentId: incident.id,
      serviceId: incident.service,
      investigationId,
      isDemo: incident.isDemo,
    });
  });
}

/** On restart, a run that was in flight cannot be resumed; mark it failed instead of leaving it running forever. */
export async function failInterruptedInvestigations(store: NightWatchStore, now = new Date().toISOString()): Promise<number> {
  if (!store.read().investigations.some((entry) => entry.status === "running")) {
    return 0;
  }
  return store.mutate((data) => {
    let count = 0;
    for (const record of data.investigations.filter((entry) => entry.status === "running")) {
      record.status = "failed";
      record.endedAt = now;
      record.error = "The NightWatch server restarted while this investigation was running.";
      record.omega = { state: "failed", detail: record.error };
      record.tirion = { state: "failed", detail: record.error, sessionId: null };
      record.timeline.push({ at: now, message: record.error });
      const target = data.incidents.find((entry) => entry.id === record.incidentId);
      if (target && target.investigationStatus === "running") target.investigationStatus = "failed";
      count += 1;
    }
    return count;
  });
}
