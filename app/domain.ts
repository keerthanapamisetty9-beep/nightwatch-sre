export const SEVERITIES = ["critical", "high", "warning", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const INCIDENT_STATUSES = ["open", "acknowledged", "investigating", "resolved"] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const SOURCES = ["prometheus", "grafana", "application", "demo", "sonarcloud"] as const;
export type IncidentSource = (typeof SOURCES)[number];

export const CATEGORIES = [
  "availability",
  "latency",
  "errors",
  "saturation",
  "resource",
  "deployment",
  "code-quality",
  "other",
] as const;
export type IncidentCategory = (typeof CATEGORIES)[number];

export type InvestigationState = "none" | "running" | "completed" | "failed";

export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, warning: 2, info: 1 };

export const STATUS_TRANSITIONS: Record<IncidentStatus, readonly IncidentStatus[]> = {
  open: ["acknowledged", "investigating", "resolved"],
  acknowledged: ["investigating", "resolved", "open"],
  investigating: ["acknowledged", "resolved"],
  resolved: ["open"],
};

export interface MetricSample {
  readonly name: string;
  readonly value: number;
  readonly unit: string | null;
  readonly observedAt: string;
  readonly source: IncidentSource;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  source: IncidentSource;
  category: IncidentCategory;
  severity: Severity;
  service: string;
  environment: string;
  status: IncidentStatus;
  firstDetectedAt: string;
  lastUpdatedAt: string;
  lastSeenAt: string;
  occurrenceCount: number;
  fingerprint: string;
  rawEventIds: string[];
  evidenceRefs: string[];
  investigationStatus: InvestigationState;
  investigationIds: string[];
  labels: Record<string, string>;
  resolution: { resolvedAt: string; note: string; by: "operator" | "source" } | null;
  notes: string;
  isDemo: boolean;
}

export interface RawEvent {
  id: string;
  receivedAt: string;
  source: IncidentSource;
  payload: unknown;
  incidentIds: string[];
  isDemo: boolean;
}

export type ActivityCategory =
  | "alert"
  | "incident"
  | "dedup"
  | "severity"
  | "status"
  | "investigation"
  | "evidence"
  | "monitoring"
  | "failure"
  | "report"
  | "demo";

export interface ActivityEvent {
  id: string;
  at: string;
  category: ActivityCategory;
  source: string;
  message: string;
  incidentId: string | null;
  serviceId: string | null;
  investigationId: string | null;
  isDemo: boolean;
}

export interface Service {
  id: string;
  name: string;
  environment: string;
  monitoringSources: IncidentSource[];
  firstSeenAt: string;
  lastSignalAt: string;
  lastAlertAt: string | null;
  lastAlertTitle: string | null;
  metrics: MetricSample[];
  isDemo: boolean;
}

export type EvidenceKind = "log" | "metric_series" | "deployment";
export type EvidenceProvenance = "demo-fixture" | "live-ingest";

/** Supporting telemetry or change evidence attached to a service; demo items are generated fixtures, never production data. */
export interface EvidenceItem {
  id: string;
  kind: EvidenceKind;
  service: string;
  environment: string;
  observedAt: string;
  summary: string;
  data: unknown;
  provenance: EvidenceProvenance;
  isDemo: boolean;
}

export type AgentStageState = "not_started" | "disabled" | "running" | "completed" | "failed" | "not_applicable";

export type FindingConfidence = "low" | "medium" | "high";

export interface RuleBasedCorrelation {
  method: "rule-based";
  rule: string;
  facts: string[];
  relatedIncidentIds: string[];
  assessedSeverity: Severity;
}

export interface OmegaAnalysis {
  runId: string;
  traceId: string;
  model: string;
  summary: string;
  hypotheses: { statement: string; confidence: FindingConfidence; evidenceIds: string[] }[];
  recommendations: { action: string; requiresHumanApproval: true }[];
  validationSteps: string[];
  toolsCalled: string[];
  evidenceIds: string[];
  codeInvestigation: { requested: boolean; reason: string };
  evidencePath: string | null;
}

export interface TirionAnalysis {
  status: "completed" | "failed";
  question: string;
  target: { service: string; repository: string; revision: string; provenance: EvidenceProvenance | "configured"; isDemo: boolean };
  sessionId: string | null;
  runId: string | null;
  evidencePath: string | null;
  proposedFix: string | null;
  relevantFiles: string[];
  reasoning: string | null;
  validationSteps: string[];
  error: string | null;
}

export interface Investigation {
  id: string;
  incidentId: string | null;
  kind: "incident" | "code-quality";
  origin: "nightwatch-app" | "imported-run";
  status: "running" | "completed" | "failed";
  startedAt: string;
  endedAt: string | null;
  title: string;
  observedFacts: string[];
  correlatedIncidentIds: string[];
  affectedServices: string[];
  assessedSeverity: Severity | null;
  hypothesis: string | null;
  supportingEvidence: string[];
  recommendations: string[];
  validationSteps: string[];
  relevantFiles: string[];
  unverifiedAssumptions: string[];
  confidence: string | null;
  safety: { planOnly: true; applyAuthorized: false; note: string };
  omega: { state: AgentStageState; detail: string };
  tirion: { state: AgentStageState; detail: string; sessionId: string | null };
  timeline: { at: string; message: string }[];
  error: string | null;
  sourceRef: string | null;
  isDemo: boolean;
  /** Present on investigations started by this version; older and imported records omit these sections. */
  correlation?: RuleBasedCorrelation;
  omegaAnalysis?: OmegaAnalysis | null;
  tirionAnalysis?: TirionAnalysis | null;
  unavailableEvidence?: UnavailableEvidence[];
}

/** Evidence an investigation could not obtain. */
export interface UnavailableEvidence {
  kind: string;
  reason: string;
  /**
   * "tool": a NightWatch tool confirmed the gap. "model": Omega asserted it in its findings and no tool
   * confirmed it. Absent on records written before the distinction existed.
   */
  source?: "tool" | "model";
}

export interface MorningReport {
  id: string;
  generatedAt: string;
  windowStart: string;
  windowEnd: string;
  title: string;
  markdown: string;
  summary: {
    alertsReceived: number;
    uniqueIncidents: number;
    criticalOrHigh: number;
    servicesAffected: number;
    investigationsCompleted: number;
    unresolvedIncidents: number;
    failedCycles: number | null;
    demoIncidents: number;
  };
}

export type CycleStatus = "pending" | "running" | "succeeded" | "failed" | "interrupted" | "skipped";

export interface MonitoringCycle {
  index: number;
  scheduledAt: string;
  startedAt: string | null;
  endedAt: string | null;
  status: CycleStatus;
  attempts: number;
  summary: string | null;
  error: string | null;
  runId: string | null;
}

export type SessionStatus = "running" | "paused" | "stopped" | "completed" | "interrupted";

export interface MonitoringSession {
  id: string;
  status: SessionStatus;
  startedAt: string;
  endsAt: string;
  durationMinutes: number;
  intervalMinutes: number;
  cycles: MonitoringCycle[];
  lastSuccessAt: string | null;
  lastFailure: { at: string; error: string } | null;
  updatedAt: string;
  /** The Morning Report the autopilot generated when this session completed; absent on older sessions. */
  reportId?: string | null;
}

export interface IngestionFailure {
  id: string;
  at: string;
  source: string;
  errors: string[];
}

export interface StoreData {
  version: 1;
  sequence: { incident: number; investigation: number; report: number };
  incidents: Incident[];
  rawEvents: RawEvent[];
  activity: ActivityEvent[];
  services: Service[];
  investigations: Investigation[];
  reports: MorningReport[];
  monitoring: MonitoringSession | null;
  ingestionFailures: IngestionFailure[];
  evidence: EvidenceItem[];
}

export function emptyStore(): StoreData {
  return {
    version: 1,
    sequence: { incident: 0, investigation: 0, report: 0 },
    incidents: [],
    rawEvents: [],
    activity: [],
    services: [],
    investigations: [],
    reports: [],
    monitoring: null,
    ingestionFailures: [],
    evidence: [],
  };
}

export function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && (SEVERITIES as readonly string[]).includes(value);
}

export function isIncidentStatus(value: unknown): value is IncidentStatus {
  return typeof value === "string" && (INCIDENT_STATUSES as readonly string[]).includes(value);
}

export function serviceIdFor(name: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return slug.length > 0 ? slug : "unknown-service";
}
