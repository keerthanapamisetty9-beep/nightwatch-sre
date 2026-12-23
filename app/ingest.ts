import { createHash, randomUUID } from "node:crypto";
import { redactSecrets } from "../credentials.js";
import {
  SEVERITY_RANK,
  SOURCES,
  serviceIdFor,
  type Incident,
  type IncidentCategory,
  type IncidentSource,
  type MetricSample,
  type Service,
  type Severity,
  type StoreData,
} from "./domain.js";
import { recordActivity, type NightWatchStore } from "./store.js";

const MAX_TEXT = 2000;
const MAX_TITLE = 200;
const MAX_ALERTS_PER_PAYLOAD = 100;
const MAX_RAW_PAYLOAD_CHARS = 16_000;

export interface NormalizedSignal {
  readonly title: string;
  readonly description: string;
  readonly source: IncidentSource;
  readonly category: IncidentCategory;
  readonly severity: Severity;
  readonly serviceName: string;
  readonly environment: string;
  readonly alertKey: string;
  readonly state: "firing" | "resolved";
  readonly occurredAt: string;
  readonly labels: Record<string, string>;
  readonly metrics: readonly { name: string; value: number; unit: string | null }[];
  readonly isDemo: boolean;
}

export type ParseResult =
  | { readonly ok: true; readonly signals: NormalizedSignal[] }
  | { readonly ok: false; readonly errors: string[] };

export interface IngestOutcome {
  readonly rawEventId: string;
  readonly results: {
    readonly incidentId: string;
    readonly action: "created" | "deduplicated" | "resolved_by_source" | "ignored_resolved";
    readonly severity: Severity;
    readonly title: string;
  }[];
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function text(value: unknown, max = MAX_TEXT): string {
  if (typeof value !== "string") {
    return "";
  }
  const trimmed = value.trim();
  return trimmed.length > max ? `${trimmed.slice(0, max)}…` : trimmed;
}

function stringLabels(value: unknown): Record<string, string> {
  const record = asRecord(value);
  const labels: Record<string, string> = {};
  if (!record) {
    return labels;
  }
  for (const [key, entry] of Object.entries(record).slice(0, 50)) {
    if (typeof entry === "string" || typeof entry === "number" || typeof entry === "boolean") {
      labels[key.slice(0, 100)] = String(entry).slice(0, 500);
    }
  }
  return labels;
}

function isoTimestamp(value: unknown, fallback: string): string {
  if (typeof value !== "string" || value.length === 0) {
    return fallback;
  }
  const parsed = Date.parse(value);
  // Alertmanager sends 0001-01-01 for unset times.
  if (Number.isNaN(parsed) || parsed < Date.UTC(2000, 0, 1)) {
    return fallback;
  }
  return new Date(parsed).toISOString();
}

export function normalizeSeverity(value: unknown, fallback: Severity = "warning"): Severity {
  if (typeof value !== "string") {
    return fallback;
  }
  const key = value.trim().toLowerCase();
  if (["critical", "crit", "p1", "sev1", "sev-1", "page", "fatal", "emergency", "blocker"].includes(key)) {
    return "critical";
  }
  if (["high", "major", "error", "err", "p2", "sev2", "sev-2", "severe"].includes(key)) {
    return "high";
  }
  if (["warning", "warn", "minor", "medium", "p3", "sev3", "sev-3"].includes(key)) {
    return "warning";
  }
  if (["info", "informational", "low", "p4", "p5", "none", "notice", "debug"].includes(key)) {
    return "info";
  }
  return fallback;
}

export function inferCategory(...parts: string[]): IncidentCategory {
  const haystack = parts
    .join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
  if (/deploy|rollout|release|canary/.test(haystack)) {
    return "deployment";
  }
  if (/latency|slow|p9[59]|response time|timeout/.test(haystack)) {
    return "latency";
  }
  if (/connection pool|saturat|queue depth|backlog|throttl|connections/.test(haystack)) {
    return "saturation";
  }
  if (/cpu|memory|oom|disk|heap|swap/.test(haystack)) {
    return "resource";
  }
  if (/5\d\d|5xx|error[ _-]?(rate|ratio)|exception|errors?\b|panic|crash/.test(haystack)) {
    return "errors";
  }
  if (/down|health ?check|unreachable|unavailable|availability|probe/.test(haystack)) {
    return "availability";
  }
  return "other";
}

function alertmanagerStyle(
  source: "prometheus" | "grafana",
  payload: Record<string, unknown>,
  now: string,
): ParseResult {
  const errors: string[] = [];
  const alerts = payload.alerts;
  if (!Array.isArray(alerts) || alerts.length === 0) {
    return { ok: false, errors: ["payload.alerts must be a non-empty array"] };
  }
  if (alerts.length > MAX_ALERTS_PER_PAYLOAD) {
    return { ok: false, errors: [`payload.alerts may contain at most ${MAX_ALERTS_PER_PAYLOAD} alerts`] };
  }
  const signals: NormalizedSignal[] = [];
  alerts.forEach((raw, index) => {
    const alert = asRecord(raw);
    if (!alert) {
      errors.push(`alerts[${index}] must be an object`);
      return;
    }
    const labels = stringLabels(alert.labels);
    const annotations = stringLabels(alert.annotations);
    const alertname = labels.alertname ?? labels.__alert_rule_title__ ?? "";
    const title = text(annotations.summary || alertname || text(payload.title), MAX_TITLE);
    if (!alertname && !title) {
      errors.push(`alerts[${index}] needs labels.alertname or annotations.summary`);
      return;
    }
    const serviceName =
      labels.service ?? labels.app ?? labels.job ?? labels.namespace ?? labels.instance ?? "";
    if (!serviceName) {
      errors.push(`alerts[${index}] needs a service, app, job, namespace, or instance label`);
      return;
    }
    const status = typeof alert.status === "string" ? alert.status.toLowerCase() : "firing";
    if (status !== "firing" && status !== "resolved") {
      errors.push(`alerts[${index}].status must be firing or resolved`);
      return;
    }
    const description = text(annotations.description || annotations.message || text(payload.message));
    const metrics: { name: string; value: number; unit: string | null }[] = [];
    const values = asRecord(alert.values);
    if (values) {
      for (const [name, value] of Object.entries(values).slice(0, 20)) {
        if (typeof value === "number" && Number.isFinite(value)) {
          metrics.push({ name: name.slice(0, 100), value, unit: null });
        }
      }
    }
    if (annotations.value !== undefined) {
      const value = Number(annotations.value);
      if (Number.isFinite(value)) {
        metrics.push({ name: alertname || "value", value, unit: annotations.unit ?? null });
      }
    }
    signals.push({
      title: title || alertname,
      description,
      source,
      category: inferCategory(alertname, title, description),
      severity: normalizeSeverity(labels.severity ?? labels.priority),
      serviceName,
      environment: labels.env ?? labels.environment ?? "production",
      alertKey: (alertname || title).toLowerCase(),
      state: status,
      occurredAt: isoTimestamp(status === "resolved" ? alert.endsAt : alert.startsAt, now),
      labels,
      metrics,
      isDemo: false,
    });
  });
  return errors.length > 0 ? { ok: false, errors } : { ok: true, signals };
}

function applicationEvent(payload: Record<string, unknown>, now: string): ParseResult {
  const errors: string[] = [];
  const serviceName = text(payload.service, 100);
  const message = text(payload.message);
  const level = typeof payload.level === "string" ? payload.level.toLowerCase() : "";
  if (!serviceName) {
    errors.push("service is required");
  }
  if (!message) {
    errors.push("message is required");
  }
  if (!["fatal", "critical", "error", "warn", "warning"].includes(level)) {
    errors.push("level must be one of fatal, critical, error, warn, warning");
  }
  if (payload.count !== undefined && (typeof payload.count !== "number" || payload.count < 1)) {
    errors.push("count must be a positive number when provided");
  }
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  const errorType = text(payload.errorType, 120);
  const severity: Severity =
    level === "fatal" || level === "critical" ? "critical" : level === "error" ? "high" : "warning";
  const title = text(errorType ? `${errorType}: ${message}` : message, MAX_TITLE);
  const metrics =
    typeof payload.count === "number" ? [{ name: "error_events", value: payload.count, unit: "events" }] : [];
  return {
    ok: true,
    signals: [
      {
        title,
        description: text(payload.stack) ? `${message}\n\n${text(payload.stack, 1500)}` : message,
        source: "application",
        category: inferCategory(errorType, message),
        severity,
        serviceName,
        environment: text(payload.environment, 40) || "production",
        alertKey: (errorType || message.replace(/\d+/g, "#")).toLowerCase().slice(0, 200),
        state: "firing",
        occurredAt: isoTimestamp(payload.timestamp, now),
        labels: stringLabels(payload.labels),
        metrics,
        isDemo: false,
      },
    ],
  };
}

const SONAR_SEVERITY: Record<string, Severity> = {
  BLOCKER: "high",
  CRITICAL: "warning",
  MAJOR: "warning",
  MINOR: "info",
  INFO: "info",
};

function sonarFindings(payload: Record<string, unknown>, now: string): ParseResult {
  const issues = payload.issues;
  if (!Array.isArray(issues) || issues.length === 0) {
    return { ok: false, errors: ["issues must be a non-empty array"] };
  }
  if (issues.length > MAX_ALERTS_PER_PAYLOAD) {
    return { ok: false, errors: [`issues may contain at most ${MAX_ALERTS_PER_PAYLOAD} findings`] };
  }
  const errors: string[] = [];
  const signals: NormalizedSignal[] = [];
  const project = text(payload.project, 200) || "codebase";
  issues.forEach((raw, index) => {
    const issue = asRecord(raw);
    const key = text(issue?.key, 200);
    const rule = text(issue?.rule, 200);
    const message = text(issue?.message);
    if (!issue || !key || !rule || !message) {
      errors.push(`issues[${index}] needs key, rule, and message`);
      return;
    }
    const component = text(issue.component, 300);
    const line = typeof issue.line === "number" ? issue.line : null;
    signals.push({
      title: text(`${rule}: ${message}`, MAX_TITLE),
      description: `SonarCloud code-quality finding (not a production outage). ${message}${
        component ? ` Location: ${component}${line !== null ? `:${line}` : ""}.` : ""
      }`,
      source: "sonarcloud",
      category: "code-quality",
      severity: SONAR_SEVERITY[String(issue.severity ?? "").toUpperCase()] ?? "info",
      serviceName: `code:${project}`,
      environment: text(payload.scope, 60) || "source",
      alertKey: `sonar:${key}`,
      state: issue.status === "CLOSED" || issue.status === "RESOLVED" ? "resolved" : "firing",
      occurredAt: now,
      labels: {
        rule,
        issueKey: key,
        ...(component ? { component } : {}),
        ...(line !== null ? { line: String(line) } : {}),
        ...(typeof issue.type === "string" ? { type: issue.type } : {}),
        ...(typeof issue.severity === "string" ? { sonarSeverity: issue.severity } : {}),
      },
      metrics: [],
      isDemo: false,
    });
  });
  return errors.length > 0 ? { ok: false, errors } : { ok: true, signals };
}

export function parseIngestPayload(source: unknown, payload: unknown, now: string): ParseResult {
  if (typeof source !== "string" || !(SOURCES as readonly string[]).includes(source)) {
    return { ok: false, errors: [`source must be one of ${SOURCES.filter((s) => s !== "demo").join(", ")}`] };
  }
  if (source === "demo") {
    return { ok: false, errors: ["demo events are created through the demo generator, not the ingest endpoint"] };
  }
  const record = asRecord(payload);
  if (!record) {
    return { ok: false, errors: ["payload must be a JSON object"] };
  }
  switch (source) {
    case "prometheus":
    case "grafana":
      return alertmanagerStyle(source, record, now);
    case "application":
      return applicationEvent(record, now);
    case "sonarcloud":
      return sonarFindings(record, now);
    default:
      return { ok: false, errors: ["unsupported source"] };
  }
}

export function fingerprintFor(signal: Pick<NormalizedSignal, "serviceName" | "alertKey" | "category" | "environment">): string {
  return createHash("sha256")
    .update(
      [serviceIdFor(signal.serviceName), signal.environment.toLowerCase(), signal.category, signal.alertKey.trim().toLowerCase()].join("|"),
    )
    .digest("hex")
    .slice(0, 24);
}

export function sanitizePayload(payload: unknown): unknown {
  let serialized: string;
  try {
    serialized = JSON.stringify(payload) ?? "null";
  } catch {
    return { note: "payload could not be serialized" };
  }
  const redacted = redactSecrets(serialized);
  if (redacted.length > MAX_RAW_PAYLOAD_CHARS) {
    return { truncated: true, preview: redacted.slice(0, MAX_RAW_PAYLOAD_CHARS) };
  }
  try {
    return JSON.parse(redacted) as unknown;
  } catch {
    return { truncated: true, preview: redacted.slice(0, MAX_RAW_PAYLOAD_CHARS) };
  }
}

function upsertService(data: StoreData, signal: NormalizedSignal, now: string): Service {
  const id = serviceIdFor(signal.serviceName);
  let service = data.services.find((entry) => entry.id === id);
  if (!service) {
    service = {
      id,
      name: signal.serviceName,
      environment: signal.environment,
      monitoringSources: [],
      firstSeenAt: now,
      lastSignalAt: now,
      lastAlertAt: null,
      lastAlertTitle: null,
      metrics: [],
      isDemo: signal.isDemo,
    };
    data.services.push(service);
  }
  if (!service.monitoringSources.includes(signal.source)) {
    service.monitoringSources.push(signal.source);
  }
  if (!signal.isDemo) {
    service.isDemo = false;
  }
  service.lastSignalAt = now;
  if (signal.state === "firing") {
    service.lastAlertAt = signal.occurredAt;
    service.lastAlertTitle = signal.title;
  }
  for (const metric of signal.metrics) {
    const sample: MetricSample = { ...metric, observedAt: signal.occurredAt, source: signal.source };
    service.metrics = [sample, ...service.metrics.filter((entry) => entry.name !== metric.name)].slice(0, 12);
  }
  return service;
}

function nextIncidentId(data: StoreData): string {
  data.sequence.incident += 1;
  return `INC-${String(data.sequence.incident).padStart(4, "0")}`;
}

export function applySignals(
  data: StoreData,
  signals: readonly NormalizedSignal[],
  context: { readonly source: IncidentSource; readonly payload: unknown; readonly now: string },
): IngestOutcome {
  const isDemo = signals.length > 0 && signals.every((signal) => signal.isDemo);
  const rawEventId = `raw_${randomUUID()}`;
  const results: IngestOutcome["results"][number][] = [];
  const rawEvent = {
    id: rawEventId,
    receivedAt: context.now,
    source: context.source,
    payload: sanitizePayload(context.payload),
    incidentIds: [] as string[],
    isDemo,
  };
  data.rawEvents.push(rawEvent);

  for (const signal of signals) {
    const service = upsertService(data, signal, context.now);
    const fingerprint = fingerprintFor(signal);
    const active = data.incidents.find(
      (incident) => incident.fingerprint === fingerprint && incident.status !== "resolved",
    );
    const demoTag = signal.isDemo ? "[DEMO] " : "";
    const alertEvent = recordActivity(data, {
      at: context.now,
      category: "alert",
      source: signal.source,
      message: `${demoTag}${signal.state === "resolved" ? "Resolved notice" : "Alert"} received: ${signal.title}`,
      incidentId: active?.id ?? null,
      serviceId: service.id,
      isDemo: signal.isDemo,
    });

    if (signal.state === "resolved") {
      if (!active) {
        results.push({ incidentId: "", action: "ignored_resolved", severity: signal.severity, title: signal.title });
        continue;
      }
      active.status = "resolved";
      active.lastUpdatedAt = context.now;
      active.lastSeenAt = signal.occurredAt;
      active.rawEventIds.push(rawEventId);
      active.resolution = {
        resolvedAt: signal.occurredAt,
        note: `The ${signal.source} source reported this alert as resolved. NightWatch performed no remediation.`,
        by: "source",
      };
      rawEvent.incidentIds.push(active.id);
      recordActivity(data, {
        at: context.now,
        category: "status",
        source: signal.source,
        message: `${demoTag}${active.id} marked resolved because the source reported the alert cleared`,
        incidentId: active.id,
        serviceId: service.id,
        isDemo: signal.isDemo,
      });
      results.push({ incidentId: active.id, action: "resolved_by_source", severity: active.severity, title: active.title });
      continue;
    }

    if (active) {
      active.occurrenceCount += 1;
      active.lastSeenAt = signal.occurredAt;
      active.lastUpdatedAt = context.now;
      active.rawEventIds.push(rawEventId);
      rawEvent.incidentIds.push(active.id);
      recordActivity(data, {
        at: context.now,
        category: "dedup",
        source: signal.source,
        message: `${demoTag}Duplicate alert folded into ${active.id} (occurrence ${active.occurrenceCount})`,
        incidentId: active.id,
        serviceId: service.id,
        isDemo: signal.isDemo,
      });
      if (SEVERITY_RANK[signal.severity] > SEVERITY_RANK[active.severity]) {
        const previous = active.severity;
        active.severity = signal.severity;
        recordActivity(data, {
          at: context.now,
          category: "severity",
          source: signal.source,
          message: `${demoTag}${active.id} severity raised from ${previous} to ${signal.severity}`,
          incidentId: active.id,
          serviceId: service.id,
          isDemo: signal.isDemo,
        });
      }
      results.push({ incidentId: active.id, action: "deduplicated", severity: active.severity, title: active.title });
      continue;
    }

    const incident: Incident = {
      id: nextIncidentId(data),
      title: signal.title,
      description: signal.description,
      source: signal.source,
      category: signal.category,
      severity: signal.severity,
      service: service.id,
      environment: signal.environment,
      status: "open",
      firstDetectedAt: signal.occurredAt,
      lastUpdatedAt: context.now,
      lastSeenAt: signal.occurredAt,
      occurrenceCount: 1,
      fingerprint,
      rawEventIds: [rawEventId],
      evidenceRefs: [],
      investigationStatus: "none",
      investigationIds: [],
      labels: signal.labels,
      resolution: null,
      notes: "",
      isDemo: signal.isDemo,
    };
    data.incidents.push(incident);
    rawEvent.incidentIds.push(incident.id);
    alertEvent.incidentId = incident.id;
    recordActivity(data, {
      at: context.now,
      category: "incident",
      source: signal.source,
      message: `${demoTag}${incident.id} created: ${incident.title} (${incident.severity})`,
      incidentId: incident.id,
      serviceId: service.id,
      isDemo: signal.isDemo,
    });
    results.push({ incidentId: incident.id, action: "created", severity: incident.severity, title: incident.title });
  }

  return { rawEventId, results };
}

export async function ingest(
  store: NightWatchStore,
  source: unknown,
  payload: unknown,
  now = new Date().toISOString(),
): Promise<{ ok: true; outcome: IngestOutcome } | { ok: false; errors: string[] }> {
  const parsed = parseIngestPayload(source, payload, now);
  if (!parsed.ok) {
    await store.mutate((data) => {
      data.ingestionFailures.push({
        id: `ingfail_${randomUUID()}`,
        at: now,
        source: typeof source === "string" ? source.slice(0, 40) : "unknown",
        errors: parsed.errors.slice(0, 20),
      });
      recordActivity(data, {
        at: now,
        category: "failure",
        source: typeof source === "string" ? source.slice(0, 40) : "ingest",
        message: `Ingestion rejected: ${parsed.errors.slice(0, 3).join("; ")}`,
      });
    });
    return { ok: false, errors: parsed.errors };
  }
  const outcome = await store.mutate((data) =>
    applySignals(data, parsed.signals, { source: source as IncidentSource, payload, now }),
  );
  return { ok: true, outcome };
}
