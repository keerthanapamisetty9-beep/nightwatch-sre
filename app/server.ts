import { timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { loadLocalEnv } from "../credentials.js";
import { generateDemoIncident, generateDemoScenario, demoTemplates, resetDemoData } from "./demo.js";
import { demoDeploymentStatus, recordDemoDeployment } from "./demo-deployment.js";
import { ingest } from "./ingest.js";
import { integrationStatus, validateIngestTokenConfig } from "./integrations.js";
import { Autopilot } from "./autopilot.js";
import {
  autopilotEnabled,
  autopilotIncludesDemo,
  investigationsEnabled,
  liveMonitoringEnabled,
  AUTOPILOT_FLAG,
  INVESTIGATIONS_FLAG,
  LIVE_MONITORING_FLAG,
} from "./feature-flags.js";
import {
  APP_INVESTIGATIONS_DIR,
  failInterruptedInvestigations,
  importRunEvidence,
  scrubText,
  startIncidentInvestigation,
  type InvestigationRunner,
} from "./investigations.js";
import { MonitoringController, type CycleRunner } from "./monitoring.js";
import {
  dashboard,
  incidentDetail,
  listActivity,
  listIncidents,
  listServices,
  serviceDetail,
  summarizeInvestigation,
  updateIncident,
} from "./queries.js";
import { generateMorningReport } from "./reports.js";
import { RunLog } from "./run-log.js";
import { NightWatchStore } from "./store.js";

export const DEFAULT_PORT = 4317;
const MAX_BODY_BYTES = 1024 * 1024;
const ID_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
const CLIENT_HEADER = "x-nightwatch-client";

const STATIC_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
};

const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Resource-Policy": "same-origin",
};

export interface AppOptions {
  readonly store: NightWatchStore;
  readonly monitoring: MonitoringController;
  readonly webDir?: string;
  readonly runsDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly investigator?: InvestigationRunner;
  /** Overrides NIGHTWATCH_ENABLE_INVESTIGATIONS (tests). */
  readonly investigations?: boolean;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(payload);
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const type = req.headers["content-type"] ?? "";
  if (Number(req.headers["content-length"] ?? 0) > MAX_BODY_BYTES) {
    req.resume();
    throw new HttpError(413, "request body exceeds 1 MB");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) {
      throw new HttpError(413, "request body exceeds 1 MB");
    }
    chunks.push(chunk as Buffer);
  }
  if (size === 0) {
    return {};
  }
  if (!type.toLowerCase().startsWith("application/json")) {
    throw new HttpError(415, "request body must be application/json");
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new HttpError(400, "request body is not valid JSON");
  }
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function tokenMatches(header: string | undefined, expected: string): boolean {
  const match = /^Bearer (\S+)$/i.exec(header ?? "");
  if (!match) return false;
  const supplied = Buffer.from(match[1]!);
  const wanted = Buffer.from(expected);
  return supplied.length === wanted.length && timingSafeEqual(supplied, wanted);
}

/**
 * Webhook ingestion is bearer-token only. The browser write header is never an alternative, and
 * without a valid NIGHTWATCH_INGEST_TOKEN ingestion fails closed. Error messages never echo tokens.
 */
function assertIngestAuthorized(req: IncomingMessage, env: NodeJS.ProcessEnv): void {
  if (validateIngestTokenConfig(env).state !== "valid") {
    throw new HttpError(403, "webhook ingestion is disabled: NIGHTWATCH_INGEST_TOKEN is not configured or is invalid");
  }
  if (!tokenMatches(req.headers.authorization, env.NIGHTWATCH_INGEST_TOKEN!)) {
    throw new HttpError(403, "missing or invalid bearer token");
  }
}

function allowedHost(req: IncomingMessage, port: number): boolean {
  const host = req.headers.host ?? "";
  return host === `127.0.0.1:${port}` || host === `localhost:${port}`;
}

/** Same-origin browser writes only: custom header (forces a CORS preflight we never grant) plus Origin check. */
function assertWriteAllowed(req: IncomingMessage, port: number): void {
  if (req.headers[CLIENT_HEADER] !== "web") {
    throw new HttpError(403, `write requests must include the ${CLIENT_HEADER} header`);
  }
  const origin = req.headers.origin;
  if (origin !== undefined && origin !== `http://127.0.0.1:${port}` && origin !== `http://localhost:${port}`) {
    throw new HttpError(403, "cross-origin write requests are not allowed");
  }
}

const COLLECTIONS_WITH_IDS = new Set(["incidents", "services", "investigations", "reports"]);
const COLLECTION_ACTIONS: Record<string, string> = { incidents: "ingest", reports: "generate" };

function routeKey(method: string, parts: readonly string[]): string {
  const [collection, second, ...rest] = parts;
  if (collection && second && COLLECTIONS_WITH_IDS.has(collection) && !(parts.length === 2 && COLLECTION_ACTIONS[collection] === second && method === "POST")) {
    return `${method} /${[collection, ":id", ...rest].join("/")}`;
  }
  return `${method} /${parts.join("/")}`;
}

function idParam(value: string | undefined): string {
  const decoded = decodeURIComponent(value ?? "");
  if (!ID_PATTERN.test(decoded)) {
    throw new HttpError(400, "invalid id");
  }
  return decoded;
}

async function serveStatic(res: ServerResponse, webDir: string, pathname: string): Promise<void> {
  const relative = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const target = normalize(join(webDir, relative));
  const type = STATIC_TYPES[extname(target)];
  if (!target.startsWith(webDir + sep) || !type) {
    throw new HttpError(404, "not found");
  }
  let body: Buffer;
  try {
    body = await readFile(target);
  } catch {
    throw new HttpError(404, "not found");
  }
  res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": type, "Cache-Control": "no-cache" });
  res.end(body);
}

export function createApp(options: AppOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const { store, monitoring } = options;
  const env = options.env ?? process.env;
  const webDir = resolve(options.webDir ?? "web");
  const investigations = options.investigations ?? investigationsEnabled(env);

  return async (req, res) => {
    const port = (req.socket.localPort ?? DEFAULT_PORT) as number;
    try {
      if (!allowedHost(req, port)) {
        throw new HttpError(421, "unexpected Host header");
      }
      const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
      const method = req.method ?? "GET";
      const path = url.pathname;
      if (!path.startsWith("/api/")) {
        if (method !== "GET" && method !== "HEAD") throw new HttpError(405, "method not allowed");
        await serveStatic(res, webDir, path);
        return;
      }
      const parts = path.split("/").filter(Boolean).slice(1);
      const query = Object.fromEntries(url.searchParams);
      const write = method !== "GET" && method !== "HEAD";

      if (write) {
        if (method === "POST" && parts[0] === "incidents" && parts[1] === "ingest" && parts.length === 2) {
          assertIngestAuthorized(req, env);
        } else {
          assertWriteAllowed(req, port);
        }
      }
      const data = () => store.read();
      const route = routeKey(method, parts);

      switch (route) {
        case "GET /health":
          return send(res, 200, {
            status: "ok",
            time: new Date().toISOString(),
            investigationsEnabled: investigations,
            liveMonitoringEnabled: monitoring.liveEnabled,
          });
        case "GET /dashboard":
          return send(res, 200, dashboard(data()));
        case "GET /incidents":
          return send(res, 200, {
            incidents: listIncidents(data(), {
              q: query.q,
              severity: query.severity,
              status: query.status,
              source: query.source,
              service: query.service,
              sort: query.sort,
            }),
          });
        case "GET /incidents/:id": {
          const detail = incidentDetail(data(), idParam(parts[1]));
          if (!detail) throw new HttpError(404, "incident not found");
          return send(res, 200, detail);
        }
        case "POST /incidents/ingest": {
          const body = await readJson(req);
          const source = query.source ?? record(body).source;
          const payload = query.source ? body : record(body).payload;
          if (source === "demo") throw new HttpError(400, "demo incidents must be created with the demo generator");
          const result = await ingest(store, source, payload);
          if (!result.ok) return send(res, 422, { error: "invalid alert payload", details: result.errors });
          return send(res, 202, result.outcome);
        }
        case "PATCH /incidents/:id": {
          const body = record(await readJson(req));
          const result = await updateIncident(store, idParam(parts[1]), body);
          if (!result.ok) throw new HttpError(result.status, result.error);
          return send(res, 200, { incident: result.incident });
        }
        case "POST /incidents/:id/investigate": {
          const result = await startIncidentInvestigation(store, idParam(parts[1]), {
            enabled: investigations,
            ...(options.runsDir ? { artifactsDir: join(options.runsDir, APP_INVESTIGATIONS_DIR) } : {}),
            ...(options.investigator ? { investigator: options.investigator } : { investigatorOptions: { env } }),
          });
          if (!result.ok) throw new HttpError(result.status, result.error);
          return send(res, 202, { investigation: result.investigation });
        }
        case "GET /services":
          return send(res, 200, { services: listServices(data()) });
        case "GET /services/:id": {
          const detail = serviceDetail(data(), idParam(parts[1]));
          if (!detail) throw new HttpError(404, "service not found");
          return send(res, 200, detail);
        }
        case "GET /activity":
          return send(res, 200, {
            activity: listActivity(data(), {
              incident: query.incident,
              service: query.service,
              category: query.category,
              since: query.since,
              until: query.until,
              limit: query.limit ? Number.parseInt(query.limit, 10) || undefined : undefined,
            }),
          });
        case "GET /investigations":
          return send(res, 200, {
            investigations: [...data().investigations]
              .sort((a, b) => b.startedAt.localeCompare(a.startedAt))
              .map(summarizeInvestigation),
          });
        case "GET /investigations/:id": {
          const id = idParam(parts[1]);
          const investigation = data().investigations.find((entry) => entry.id === id);
          if (!investigation) throw new HttpError(404, "investigation not found");
          return send(res, 200, { investigation });
        }
        case "GET /reports":
          return send(res, 200, {
            reports: [...data().reports]
              .reverse()
              .map(({ markdown: _markdown, ...rest }) => rest),
          });
        case "GET /reports/:id": {
          const id = idParam(parts[1]);
          const report = data().reports.find((entry) => entry.id === id);
          if (!report) throw new HttpError(404, "report not found");
          return send(res, 200, { report });
        }
        case "GET /reports/:id/download": {
          const id = idParam(parts[1]);
          const report = data().reports.find((entry) => entry.id === id);
          if (!report) throw new HttpError(404, "report not found");
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": `attachment; filename="nightwatch-${report.id}-${report.generatedAt.slice(0, 10)}.md"`,
            "Cache-Control": "no-store",
          });
          res.end(report.markdown);
          return;
        }
        case "POST /reports/generate": {
          const body = record(await readJson(req));
          const report = await generateMorningReport(store, { windowHours: body.windowHours });
          return send(res, 201, { report });
        }
        case "GET /monitoring/session":
          return send(res, 200, { session: monitoring.session(), liveEnabled: monitoring.liveEnabled });
        case "POST /monitoring/start": {
          const body = record(await readJson(req));
          const result = await monitoring.start({ durationMinutes: body.durationMinutes, intervalMinutes: body.intervalMinutes });
          if (!result.ok) throw new HttpError(result.status, result.error);
          return send(res, 201, { session: result.session });
        }
        case "POST /monitoring/stop":
        case "POST /monitoring/pause":
        case "POST /monitoring/resume": {
          await readJson(req);
          const action = parts[1] as "stop" | "pause" | "resume";
          const result = await monitoring[action]();
          if (!result.ok) throw new HttpError(result.status, result.error);
          return send(res, 200, { session: result.session });
        }
        case "GET /integrations":
          return send(res, 200, integrationStatus(data(), env, { investigations, liveMonitoring: monitoring.liveEnabled }));
        case "GET /demo/templates":
          return send(res, 200, { templates: demoTemplates() });
        case "POST /demo/incident": {
          const body = record(await readJson(req));
          try {
            const outcome = await generateDemoIncident(store, typeof body.template === "string" ? { template: body.template } : {});
            return send(res, 201, outcome);
          } catch (error) {
            throw new HttpError(400, error instanceof Error ? error.message : "invalid demo request");
          }
        }
        case "POST /demo/scenario": {
          await readJson(req);
          return send(res, 201, await generateDemoScenario(store));
        }
        case "POST /demo/reset": {
          const body = record(await readJson(req));
          try {
            return send(res, 200, await resetDemoData(store, body.confirm));
          } catch (error) {
            throw new HttpError(400, error instanceof Error ? error.message : "reset not confirmed");
          }
        }
        case "GET /demo/deployment":
          return send(res, 200, { deployment: demoDeploymentStatus(data()) });
        case "POST /demo/deployment": {
          const result = await recordDemoDeployment(store, await readJson(req));
          if (!result.ok) throw new HttpError(result.status, result.error);
          return send(res, result.recorded ? 201 : 200, { recorded: result.recorded, evidence: result.evidence, deployment: result.status });
        }
        case "POST /evidence/import": {
          await readJson(req);
          return send(res, 200, await importRunEvidence(store, options.runsDir));
        }
        default:
          throw new HttpError(404, "unknown API route");
      }
    } catch (error) {
      if (error instanceof HttpError) {
        send(res, error.status, { error: error.message });
        return;
      }
      console.error(`[nightwatch] ${scrubText(error instanceof Error ? error.stack ?? error.message : String(error))}`);
      send(res, 500, { error: "internal error" });
    }
  };
}

export async function startNightWatch(
  options: {
    readonly port?: number;
    readonly storePath?: string;
    readonly runsDir?: string;
    readonly webDir?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly cycleRunner?: CycleRunner;
    readonly investigator?: InvestigationRunner;
    readonly investigations?: boolean;
    readonly liveMonitoring?: boolean;
    readonly importRuns?: boolean;
    /** Defaults to NIGHTWATCH_AUTOPILOT=1. */
    readonly autopilot?: boolean;
    readonly autopilotIncludeDemo?: boolean;
    /** Session shape the autopilot starts; defaults to 360 minutes every 30 minutes. */
    readonly sessionDurationMinutes?: number;
    readonly sessionIntervalMinutes?: number;
    /** Time source for monitoring, investigations, reports and the run log (tests accelerate it). */
    readonly clock?: () => string;
    readonly tickMs?: number;
    readonly cycleTimeoutMs?: number;
    readonly investigationDeadlineMs?: number;
  } = {},
): Promise<{
  server: Server;
  store: NightWatchStore;
  monitoring: MonitoringController;
  autopilot: Autopilot | null;
  runLog: RunLog | null;
  port: number;
  close(): Promise<void>;
}> {
  const env = options.env ?? process.env;
  const investigations = options.investigations ?? investigationsEnabled(env);
  const liveMonitoring = options.liveMonitoring ?? liveMonitoringEnabled(env);
  const autopilotOn = options.autopilot ?? autopilotEnabled(env);
  const runsRoot = options.runsDir ?? resolve("runs");
  const runLog = autopilotOn ? RunLog.inRunsDir(runsRoot, options.clock) : null;
  const store = new NightWatchStore(options.storePath);
  let autopilot: Autopilot | null = null;
  const monitoring = new MonitoringController(store, {
    ...(options.cycleRunner ? { runner: options.cycleRunner } : {}),
    ...(options.clock ? { now: options.clock } : {}),
    ...(options.tickMs !== undefined ? { tickMs: options.tickMs } : {}),
    ...(options.cycleTimeoutMs !== undefined ? { cycleTimeoutMs: options.cycleTimeoutMs } : {}),
    onEvent: (event) => autopilot?.onMonitoringEvent(event),
    liveEnabled: liveMonitoring,
  });
  const sessionBefore = store.read().monitoring?.status ?? "none";
  await monitoring.init();
  const interruptedInvestigations = await failInterruptedInvestigations(store, options.clock?.());
  if (options.importRuns !== false) {
    await importRunEvidence(store, options.runsDir);
  }
  if (autopilotOn && runLog) {
    autopilot = new Autopilot({
      store,
      monitoring,
      runLog,
      reportsDir: join(runsRoot, "reports"),
      includeDemo: options.autopilotIncludeDemo ?? autopilotIncludesDemo(env),
      ...(options.clock ? { clock: options.clock } : {}),
      ...(options.tickMs !== undefined ? { tickMs: options.tickMs } : {}),
      ...(options.sessionDurationMinutes !== undefined ? { durationMinutes: options.sessionDurationMinutes } : {}),
      ...(options.sessionIntervalMinutes !== undefined ? { intervalMinutes: options.sessionIntervalMinutes } : {}),
      bootFacts: {
        interruptedSession: sessionBefore === "running",
        interruptedInvestigations,
        liveMonitoring,
        investigations,
      },
      startInvestigation: (incidentId) =>
        startIncidentInvestigation(store, incidentId, {
          enabled: investigations,
          requestedBy: "autopilot",
          artifactsDir: join(runsRoot, APP_INVESTIGATIONS_DIR),
          ...(options.clock ? { now: options.clock } : {}),
          ...(options.investigationDeadlineMs !== undefined ? { deadlineMs: options.investigationDeadlineMs } : {}),
          ...(options.investigator ? { investigator: options.investigator } : { investigatorOptions: { env } }),
        }),
    });
  }
  const handler = createApp({
    store,
    monitoring,
    env,
    investigations,
    ...(options.webDir ? { webDir: options.webDir } : {}),
    ...(options.runsDir ? { runsDir: options.runsDir } : {}),
    ...(options.investigator ? { investigator: options.investigator } : {}),
  });
  const server = createServer((req, res) => void handler(req, res));
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? DEFAULT_PORT, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : (options.port ?? DEFAULT_PORT);
  // Boot after listening, so a supervisor sees the port before the first (possibly long) cycle starts.
  await autopilot?.boot();
  return {
    server,
    store,
    monitoring,
    autopilot,
    runLog,
    port,
    close: () =>
      new Promise<void>((resolveClose) => {
        autopilot?.dispose();
        monitoring.dispose();
        server.close(() => resolveClose());
        server.closeAllConnections();
      }),
  };
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  return typeof entry === "string" && pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isDirectRun()) {
  loadLocalEnv();
  const port = Number.parseInt(process.env.NIGHTWATCH_PORT ?? "", 10) || DEFAULT_PORT;
  const storePath = process.env.NIGHTWATCH_STORE_PATH?.trim();
  const app = await startNightWatch({ port, ...(storePath ? { storePath: resolve(storePath) } : {}) });
  console.log(`NightWatch SRE running at http://127.0.0.1:${app.port}`);
  console.log(`Agent investigations (Omega/Tirion): ${investigationsEnabled() ? "enabled" : `disabled (set ${INVESTIGATIONS_FLAG}=1 to allow)`}`);
  console.log(`Live monitoring (SonarCloud + model cycles): ${liveMonitoringEnabled() ? "enabled" : `disabled (set ${LIVE_MONITORING_FLAG}=1 to allow)`}`);
  console.log(
    `Autopilot (unattended start/resume, investigations, Morning Report): ${app.autopilot ? `enabled; run log ${app.runLog?.path}` : `disabled (set ${AUTOPILOT_FLAG}=1 to allow)`}`,
  );
  let shuttingDown = false;
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.on(signal, () => {
      if (shuttingDown) return;
      shuttingDown = true;
      app.runLog?.safeAppend({ type: "shutdown", sessionId: app.store.read().monitoring?.id ?? null, signal });
      const force = setTimeout(() => process.exit(0), 5_000);
      force.unref();
      void app.close().then(() => process.exit(0));
    });
  }
}
