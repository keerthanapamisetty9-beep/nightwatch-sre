import { accessSync, constants, readFileSync } from "node:fs";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { compareCodeUnits } from "../compare.js";
import type { IncidentSource, RawEvent, StoreData } from "./domain.js";
import {
  INVESTIGATIONS_FLAG,
  LIVE_MONITORING_FLAG,
  investigationsEnabled,
  legacyAgentRunsFlagSet,
  liveMonitoringEnabled,
} from "./feature-flags.js";

export type ConnectionState = "connected" | "configured" | "receiving" | "not_configured" | "not_connected" | "disabled";

export interface IngestionResultSummary {
  readonly status: "accepted" | "rejected";
  readonly at: string;
  readonly summary: string;
}

export interface IntegrationStatus {
  readonly id: string;
  readonly name: string;
  readonly role: string;
  readonly state: ConnectionState;
  readonly detail: string;
  readonly lastActivityAt: string | null;
  readonly lastResult?: IngestionResultSummary | null;
  /** Latest finding imported from local CLI run evidence; history only, not proof of a live connection. */
  readonly historicalEvidenceAt?: string | null;
}

export interface IngestAuthConfigStatus {
  readonly state: "not_configured" | "valid" | "invalid";
  readonly detail: string;
}

export const MIN_INGEST_TOKEN_LENGTH = 16;

/** Validates NIGHTWATCH_INGEST_TOKEN without ever returning or logging its value. */
export function validateIngestTokenConfig(env: NodeJS.ProcessEnv = process.env): IngestAuthConfigStatus {
  const raw = env.NIGHTWATCH_INGEST_TOKEN;
  if (typeof raw !== "string" || raw.length === 0) {
    return {
      state: "not_configured",
      detail: "NIGHTWATCH_INGEST_TOKEN is not set. Webhook ingestion is disabled: every POST /api/incidents/ingest is rejected until a valid bearer token is configured.",
    };
  }
  if (/\s/.test(raw)) {
    return {
      state: "invalid",
      detail: "NIGHTWATCH_INGEST_TOKEN contains whitespace and is rejected. Webhook ingestion is disabled until a single non-whitespace token of at least 16 characters is set.",
    };
  }
  if (raw.length < MIN_INGEST_TOKEN_LENGTH) {
    return {
      state: "invalid",
      detail: `NIGHTWATCH_INGEST_TOKEN is shorter than ${MIN_INGEST_TOKEN_LENGTH} characters and is rejected. Webhook ingestion is disabled until it is fixed.`,
    };
  }
  return {
    state: "valid",
    detail: "NIGHTWATCH_INGEST_TOKEN is configured. Every POST /api/incidents/ingest must send Authorization: Bearer <token>.",
  };
}

function present(env: NodeJS.ProcessEnv, name: string): boolean {
  const value = env[name];
  return typeof value === "string" && value.trim().length > 0;
}

function executableOnPath(command: string, env: NodeJS.ProcessEnv): boolean {
  const candidates = isAbsolute(command) ? [command] : (env.PATH ?? "").split(delimiter).filter(Boolean).map((dir) => join(dir, command));
  return candidates.some((candidate) => {
    try {
      accessSync(candidate, constants.X_OK);
      return true;
    } catch {
      return false;
    }
  });
}

function isImportedEvidence(event: Readonly<RawEvent>): boolean {
  const payload = event.payload;
  return payload !== null && typeof payload === "object" && "importedFrom" in payload;
}

function liveEvents(data: Readonly<StoreData>, source: IncidentSource): readonly RawEvent[] {
  return data.rawEvents.filter((event) => event.source === source && !event.isDemo && !isImportedEvidence(event));
}

function lastReceived(data: Readonly<StoreData>, source: IncidentSource): string | null {
  return liveEvents(data, source).at(-1)?.receivedAt ?? null;
}

function lastIngestionResult(data: Readonly<StoreData>, source: IncidentSource): IngestionResultSummary | null {
  const lastEvent = liveEvents(data, source).at(-1);
  const lastFailure = data.ingestionFailures.filter((failure) => failure.source === source).at(-1);
  if (!lastEvent && !lastFailure) {
    return null;
  }
  if (lastFailure && (!lastEvent || lastFailure.at > lastEvent.receivedAt)) {
    return {
      status: "rejected",
      at: lastFailure.at,
      summary: `Rejected: ${lastFailure.errors[0] ?? "invalid payload"}`,
    };
  }
  return {
    status: "accepted",
    at: lastEvent!.receivedAt,
    summary: `Accepted (${lastEvent!.incidentIds.length} incident ref(s))`,
  };
}

function configuredModel(): string | null {
  try {
    const spec = JSON.parse(readFileSync(resolve("omega.agent.json"), "utf8")) as { model?: unknown };
    return typeof spec.model === "string" ? spec.model : null;
  } catch {
    return null;
  }
}

/** Connection status built from presence checks and recorded evidence only; secret values never leave this function. */
export function integrationStatus(
  data: Readonly<StoreData>,
  env: NodeJS.ProcessEnv = process.env,
  flags: { readonly investigations: boolean; readonly liveMonitoring: boolean } = {
    investigations: investigationsEnabled(env),
    liveMonitoring: liveMonitoringEnabled(env),
  },
): {
  readonly integrations: IntegrationStatus[];
  readonly investigationsEnabled: boolean;
  readonly liveMonitoringEnabled: boolean;
  /** True when the retired combined flag is still set; it enables nothing. */
  readonly legacyAgentRunsFlagIgnored: boolean;
  /** Always true: the server rejects every ingest request without the configured bearer token. */
  readonly ingestTokenRequired: true;
  /** True only when a valid token is configured; otherwise ingestion fails closed. */
  readonly ingestEnabled: boolean;
  readonly ingestAuth: IngestAuthConfigStatus;
} {
  const sonarToken = present(env, "SONAR_TOKEN");
  const modelKey = present(env, "GEMINI_API_KEY") || present(env, "GOOGLE_API_KEY");
  const tirionFound = executableOnPath(env.TIRION_BIN?.trim() || "tirion", env);
  const investigations = flags.investigations;
  const ingestAuth = validateIngestTokenConfig(env);
  const model = configuredModel();
  const latest = (values: readonly (string | null | undefined)[]): string | null =>
    values.filter((value): value is string => Boolean(value)).sort(compareCodeUnits).at(-1) ?? null;
  const sonarActivity = latest([
    ...(data.monitoring?.cycles.filter((cycle) => cycle.status === "succeeded").map((cycle) => cycle.endedAt) ?? []),
    lastReceived(data, "sonarcloud"),
  ]);
  const sonarHistory =
    latest(
      data.investigations
        .filter((entry) => entry.kind === "code-quality" && entry.origin === "imported-run")
        .map((entry) => entry.endedAt ?? entry.startedAt),
    ) ?? latest(data.rawEvents.filter((event) => event.source === "sonarcloud" && isImportedEvidence(event)).map((event) => event.receivedAt));
  const sonarDetail = [
    sonarToken ? "SONAR_TOKEN is set on the server." : "SONAR_TOKEN is not set on the server.",
    ...(sonarHistory
      ? ["Existing findings were imported from historical CLI run evidence and do not indicate a current connection."]
      : []),
    flags.liveMonitoring
      ? "Live monitoring sessions are enabled and call SonarCloud and the model provider."
      : `Live monitoring sessions are disabled; set ${LIVE_MONITORING_FLAG}=1 on the server to allow them.`,
  ].join(" ");

  const telemetry = (id: IncidentSource, name: string, emptyDetail: string): IntegrationStatus => {
    const last = lastReceived(data, id);
    const result = lastIngestionResult(data, id);
    const enabled = ingestAuth.state === "valid";
    const state: ConnectionState = !enabled ? "not_configured" : last ? "receiving" : "configured";
    const detail = !enabled
      ? last
        ? `${emptyDetail} Earlier ${name} alerts are history only; ingestion is currently disabled.`
        : emptyDetail
      : last
        ? "Alerts are arriving at the ingest endpoint."
        : `Webhook auth is configured, but no ${name} alerts have been received yet.`;
    return {
      id,
      name,
      role: id === "application" ? "Application error logs" : "Metrics alerts",
      state,
      detail,
      lastActivityAt: last,
      lastResult: result,
    };
  };

  return {
    integrations: [
      {
        id: "sonarcloud",
        name: "SonarCloud",
        role: "Code-quality signal (not production outages)",
        state: sonarToken ? "configured" : "not_configured",
        detail: sonarDetail,
        lastActivityAt: sonarActivity,
        lastResult: lastIngestionResult(data, "sonarcloud"),
        historicalEvidenceAt: sonarHistory,
      },
      {
        id: "model",
        name: "Model provider",
        role: model ? `Omega agent model ${model}` : "Omega agent model",
        state: modelKey ? "configured" : "not_configured",
        detail: modelKey ? "A Gemini/Google API key is set on the server." : "GEMINI_API_KEY or GOOGLE_API_KEY is not set on the server.",
        lastActivityAt: null,
        lastResult: null,
      },
      {
        id: "omega",
        name: "Omega",
        role: "Model-driven incident investigator (read-only tools)",
        state: investigations ? "configured" : "disabled",
        detail: investigations
          ? "Agent investigations are enabled: Investigate runs Omega with read-only evidence tools and the hosted model."
          : `Agent investigations are disabled: Investigate records rule-based correlation only. Start the server with ${INVESTIGATIONS_FLAG}=1 to allow Omega runs.`,
        lastActivityAt: null,
        lastResult: null,
      },
      {
        id: "tirion",
        name: "Tirion",
        role: "Plan-only code specialist, invoked by Omega",
        state: !tirionFound ? "not_configured" : investigations ? "configured" : "disabled",
        detail: tirionFound
          ? investigations
            ? "Tirion executable found; Omega may request plan-only code analysis of repositories named by deployment evidence."
            : `Tirion executable found; runs are disabled until ${INVESTIGATIONS_FLAG}=1.`
          : "Tirion executable was not found on the server PATH (or TIRION_BIN).",
        lastActivityAt: data.investigations
          .filter((entry) => entry.tirion.state === "completed")
          .map((entry) => entry.endedAt ?? entry.startedAt)
          .sort(compareCodeUnits)
          .at(-1) ?? null,
        lastResult: null,
      },
      telemetry("prometheus", "Prometheus", 'Not configured: set NIGHTWATCH_INGEST_TOKEN and point Alertmanager at POST /api/incidents/ingest?source=prometheus.'),
      telemetry("grafana", "Grafana", 'Not configured: set NIGHTWATCH_INGEST_TOKEN and point a Grafana webhook contact point at POST /api/incidents/ingest?source=grafana.'),
      telemetry("application", "Application logs", 'Not configured: set NIGHTWATCH_INGEST_TOKEN and send error events to POST /api/incidents/ingest?source=application.'),
    ],
    investigationsEnabled: investigations,
    liveMonitoringEnabled: flags.liveMonitoring,
    legacyAgentRunsFlagIgnored: legacyAgentRunsFlagSet(env),
    ingestTokenRequired: true,
    ingestEnabled: ingestAuth.state === "valid",
    ingestAuth,
  };
}
