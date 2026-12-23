import {
  SEVERITY_RANK,
  STATUS_TRANSITIONS,
  isIncidentStatus,
  type ActivityEvent,
  type Incident,
  type IncidentCategory,
  type IncidentStatus,
  type Investigation,
  type Service,
  type Severity,
  type StoreData,
} from "./domain.js";
import { recordActivity, type NightWatchStore } from "./store.js";

export type ServiceHealth = "critical" | "degraded" | "warning" | "operational" | "code-quality";

const STATUS_ORDER: Record<IncidentStatus, number> = { open: 0, acknowledged: 1, investigating: 2, resolved: 3 };

export interface IncidentQuery {
  readonly q?: string;
  readonly severity?: string;
  readonly status?: string;
  readonly source?: string;
  readonly service?: string;
  readonly sort?: string;
  readonly includeDemo?: boolean;
}

export function listIncidents(data: Readonly<StoreData>, query: IncidentQuery = {}): Incident[] {
  const needle = query.q?.trim().toLowerCase() ?? "";
  const severities = query.severity ? query.severity.split(",") : null;
  const statuses = query.status ? query.status.split(",") : null;
  const sources = query.source ? query.source.split(",") : null;
  const incidents = data.incidents.filter((incident) => {
    if (query.includeDemo === false && incident.isDemo) return false;
    if (severities && !severities.includes(incident.severity)) return false;
    if (statuses && !statuses.includes(incident.status)) return false;
    if (sources && !sources.includes(incident.source)) return false;
    if (query.service && incident.service !== query.service) return false;
    if (needle) {
      const haystack = `${incident.id} ${incident.title} ${incident.service} ${incident.description}`.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
  const sort = query.sort ?? "newest";
  return incidents.sort((a, b) => {
    if (sort === "severity") {
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.lastSeenAt.localeCompare(a.lastSeenAt);
    }
    if (sort === "status") {
      return STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || b.lastSeenAt.localeCompare(a.lastSeenAt);
    }
    return b.firstDetectedAt.localeCompare(a.firstDetectedAt);
  });
}

const RUNBOOK_CHECKLIST: Record<IncidentCategory, readonly string[]> = {
  availability: [
    "Confirm which replicas or endpoints are failing health checks.",
    "Check recent deploys, config changes, and dependency status for the service.",
    "Decide with the on-call owner whether to fail over or roll back.",
  ],
  latency: [
    "Compare current latency with the previous baseline window.",
    "Check downstream dependencies (database, caches, third-party APIs) for matching slowdowns.",
    "Review recent deploys and traffic changes for the affected endpoints.",
  ],
  errors: [
    "Group errors by endpoint and exception type to find the dominant failure.",
    "Correlate the first error timestamp with deploys and dependency incidents.",
    "Confirm customer impact before choosing a rollback or mitigation.",
  ],
  saturation: [
    "Identify which clients hold the most connections or queue slots.",
    "Check for slow queries or lock contention that keep resources busy.",
    "Evaluate temporary limits or scaling with the service owner.",
  ],
  resource: [
    "Check whether utilization growth is gradual (leak) or sudden (traffic/deploy).",
    "Review container limits and recent resource configuration changes.",
    "Plan scaling or restart only with owner approval.",
  ],
  deployment: [
    "Identify the exact release and its rollout start time.",
    "Compare error and latency metrics before and after the rollout.",
    "Prepare a rollback plan and get human approval before executing it.",
  ],
  "code-quality": [
    "Review the flagged code location and rule documentation.",
    "Confirm whether the finding affects runtime behavior before prioritizing.",
    "Fix through the normal pull-request and review process.",
  ],
  other: [
    "Review the original alert and related events for context.",
    "Identify the owning team and confirm impact.",
  ],
};

export function incidentDetail(data: Readonly<StoreData>, id: string) {
  const incident = data.incidents.find((entry) => entry.id === id);
  if (!incident) {
    return null;
  }
  const windowMs = 60 * 60 * 1000;
  const detected = Date.parse(incident.firstDetectedAt);
  const related = data.incidents
    .filter(
      (entry) =>
        entry.id !== incident.id &&
        entry.isDemo === incident.isDemo &&
        (entry.service === incident.service || Math.abs(Date.parse(entry.firstDetectedAt) - detected) <= windowMs),
    )
    .sort((a, b) => b.firstDetectedAt.localeCompare(a.firstDetectedAt))
    .slice(0, 10)
    .map((entry) => ({
      id: entry.id,
      title: entry.title,
      severity: entry.severity,
      status: entry.status,
      service: entry.service,
      firstDetectedAt: entry.firstDetectedAt,
      relation: entry.service === incident.service ? "same service" : "within 1 hour",
    }));
  const rawEvents = data.rawEvents
    .filter((event) => incident.rawEventIds.includes(event.id))
    .slice(-20)
    .reverse();
  const timeline = data.activity
    .filter((event) => event.incidentId === incident.id)
    .sort((a, b) => b.at.localeCompare(a.at));
  const investigations = data.investigations
    .filter((investigation) => investigation.incidentId === incident.id)
    .sort((a, b) => b.startedAt.localeCompare(a.startedAt))
    .map(summarizeInvestigation);
  return {
    incident,
    service: data.services.find((service) => service.id === incident.service) ?? null,
    allowedTransitions: STATUS_TRANSITIONS[incident.status],
    related,
    rawEvents,
    timeline,
    investigations,
    runbookChecklist: RUNBOOK_CHECKLIST[incident.category],
  };
}

export interface IncidentPatch {
  readonly status?: unknown;
  readonly notes?: unknown;
  readonly resolutionNote?: unknown;
}

export async function updateIncident(
  store: NightWatchStore,
  id: string,
  patch: IncidentPatch,
  now = new Date().toISOString(),
): Promise<{ ok: true; incident: Incident } | { ok: false; status: number; error: string }> {
  if (patch.status !== undefined && !isIncidentStatus(patch.status)) {
    return { ok: false, status: 400, error: "status must be one of open, acknowledged, investigating, resolved" };
  }
  if (patch.notes !== undefined && (typeof patch.notes !== "string" || patch.notes.length > 4000)) {
    return { ok: false, status: 400, error: "notes must be a string of at most 4000 characters" };
  }
  if (patch.resolutionNote !== undefined && (typeof patch.resolutionNote !== "string" || patch.resolutionNote.length > 2000)) {
    return { ok: false, status: 400, error: "resolutionNote must be a string of at most 2000 characters" };
  }
  return store.mutate((data) => {
    const incident = data.incidents.find((entry) => entry.id === id);
    if (!incident) {
      return { ok: false as const, status: 404, error: "incident not found" };
    }
    const demoTag = incident.isDemo ? "[DEMO] " : "";
    if (patch.status !== undefined && patch.status !== incident.status) {
      const next = patch.status as IncidentStatus;
      if (!STATUS_TRANSITIONS[incident.status].includes(next)) {
        return {
          ok: false as const,
          status: 409,
          error: `cannot move ${incident.id} from ${incident.status} to ${next}`,
        };
      }
      const previous = incident.status;
      incident.status = next;
      if (next === "resolved") {
        const note = typeof patch.resolutionNote === "string" && patch.resolutionNote.trim() ? patch.resolutionNote.trim() : "Resolved by operator.";
        incident.resolution = { resolvedAt: now, note, by: "operator" };
      } else if (previous === "resolved") {
        incident.resolution = null;
      }
      recordActivity(data, {
        at: now,
        category: "status",
        source: "operator",
        message: `${demoTag}${incident.id} status changed from ${previous} to ${next}`,
        incidentId: incident.id,
        serviceId: incident.service,
        isDemo: incident.isDemo,
      });
    }
    if (typeof patch.notes === "string" && patch.notes !== incident.notes) {
      incident.notes = patch.notes;
      recordActivity(data, {
        at: now,
        category: "incident",
        source: "operator",
        message: `${demoTag}${incident.id} notes updated`,
        incidentId: incident.id,
        serviceId: incident.service,
        isDemo: incident.isDemo,
      });
    }
    incident.lastUpdatedAt = now;
    return { ok: true as const, incident: structuredClone(incident) };
  });
}

function activeIncidents(data: Readonly<StoreData>, serviceId: string): Incident[] {
  return data.incidents.filter((incident) => incident.service === serviceId && incident.status !== "resolved");
}

export function serviceHealth(service: Service, active: readonly Incident[]): ServiceHealth {
  if (service.monitoringSources.length === 1 && service.monitoringSources[0] === "sonarcloud") {
    return "code-quality";
  }
  const operational = active.filter((incident) => incident.category !== "code-quality");
  const worst = operational.reduce<Severity | null>(
    (current, incident) => (current === null || SEVERITY_RANK[incident.severity] > SEVERITY_RANK[current] ? incident.severity : current),
    null,
  );
  if (worst === "critical") return "critical";
  if (worst === "high") return "degraded";
  if (worst === "warning") return "warning";
  return "operational";
}

function availability(service: Service): { value: number; unit: string; observedAt: string } | null {
  const sample = service.metrics.find((metric) => /availability|uptime|success_ratio/i.test(metric.name));
  return sample ? { value: sample.value, unit: sample.unit ?? "%", observedAt: sample.observedAt } : null;
}

export function listServices(data: Readonly<StoreData>) {
  return data.services
    .map((service) => {
      const active = activeIncidents(data, service.id);
      return {
        ...service,
        health: serviceHealth(service, active),
        activeIncidents: active.length,
        totalIncidents: data.incidents.filter((incident) => incident.service === service.id).length,
        availability: availability(service),
      };
    })
    .sort((a, b) => b.activeIncidents - a.activeIncidents || b.lastSignalAt.localeCompare(a.lastSignalAt));
}

export function serviceDetail(data: Readonly<StoreData>, id: string) {
  const summary = listServices(data).find((service) => service.id === id);
  if (!summary) {
    return null;
  }
  const incidents = listIncidents(data, { service: id });
  const incidentIds = new Set(incidents.map((incident) => incident.id));
  return {
    service: summary,
    incidents,
    alerts: data.activity
      .filter((event) => event.serviceId === id && (event.category === "alert" || event.category === "dedup"))
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 50),
    healthTimeline: data.activity
      .filter(
        (event) =>
          event.serviceId === id && ["incident", "status", "severity"].includes(event.category),
      )
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 50),
    investigations: data.investigations
      .filter(
        (investigation) =>
          (investigation.incidentId !== null && incidentIds.has(investigation.incidentId)) ||
          investigation.affectedServices.includes(id),
      )
      .map(summarizeInvestigation),
  };
}

export function summarizeInvestigation(investigation: Investigation) {
  return {
    id: investigation.id,
    incidentId: investigation.incidentId,
    kind: investigation.kind,
    origin: investigation.origin,
    status: investigation.status,
    title: investigation.title,
    startedAt: investigation.startedAt,
    endedAt: investigation.endedAt,
    omega: investigation.omega.state,
    tirion: investigation.tirion.state,
    hasHypothesis: investigation.hypothesis !== null,
    findings: investigation.omegaAnalysis
      ? "omega-model"
      : investigation.origin === "imported-run"
        ? "cli-run"
        : investigation.correlation
          ? "rule-based"
          : "legacy",
    isDemo: investigation.isDemo,
  };
}

export interface ActivityQuery {
  readonly incident?: string;
  readonly service?: string;
  readonly category?: string;
  readonly since?: string;
  readonly until?: string;
  readonly limit?: number;
}

export function listActivity(data: Readonly<StoreData>, query: ActivityQuery = {}): ActivityEvent[] {
  const categories = query.category ? query.category.split(",") : null;
  const since = query.since ? Date.parse(query.since) : null;
  const until = query.until ? Date.parse(query.until) : null;
  const limit = Math.min(Math.max(query.limit ?? 200, 1), 1000);
  return data.activity
    .filter((event) => {
      if (query.incident && event.incidentId !== query.incident) return false;
      if (query.service && event.serviceId !== query.service) return false;
      if (categories && !categories.includes(event.category)) return false;
      const at = Date.parse(event.at);
      if (since !== null && !Number.isNaN(since) && at < since) return false;
      if (until !== null && !Number.isNaN(until) && at > until) return false;
      return true;
    })
    .sort((a, b) => b.at.localeCompare(a.at))
    .slice(0, limit);
}

export function dashboard(data: Readonly<StoreData>) {
  const active = data.incidents.filter((incident) => incident.status !== "resolved");
  const services = listServices(data);
  const investigationsRunning = data.investigations.filter((entry) => entry.status === "running").length;
  const investigationsCompleted = data.investigations.filter((entry) => entry.status === "completed").length;
  const session = data.monitoring;
  const cycles = session?.cycles ?? [];
  const now = Date.now();
  const hourly: { hour: string; count: number }[] = [];
  for (let offset = 11; offset >= 0; offset -= 1) {
    const start = new Date(now - offset * 3_600_000);
    start.setMinutes(0, 0, 0);
    const end = start.getTime() + 3_600_000;
    hourly.push({
      hour: start.toISOString(),
      count: data.rawEvents.filter((event) => {
        const at = Date.parse(event.receivedAt);
        return at >= start.getTime() && at < end;
      }).length,
    });
  }
  return {
    metrics: {
      activeIncidents: active.length,
      criticalIncidents: active.filter((incident) => incident.severity === "critical").length,
      servicesMonitored: services.length,
      alertsReceived: data.rawEvents.length,
      investigationsRunning,
      investigationsCompleted,
      demoIncidents: data.incidents.filter((incident) => incident.isDemo).length,
    },
    alertsByHour: hourly,
    services: services.slice(0, 8),
    recentIncidents: listIncidents(data, { sort: "newest" }).slice(0, 8),
    monitoring: session
      ? {
          status: session.status,
          startedAt: session.startedAt,
          endsAt: session.endsAt,
          lastSuccessAt: session.lastSuccessAt,
          cyclesCompleted: cycles.filter((cycle) => cycle.status === "succeeded").length,
          cyclesFailed: cycles.filter((cycle) => cycle.status === "failed").length,
          cyclesTotal: cycles.length,
          lastFailure: session.lastFailure,
        }
      : null,
    activity: listActivity(data, { limit: 12 }),
  };
}
