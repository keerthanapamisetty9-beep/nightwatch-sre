import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Incident, Investigation, StoreData } from "./domain.js";
import { agentInvestigationActive } from "./investigations.js";
import type { MonitoringController, MonitoringEvent } from "./monitoring.js";
import { generateMorningReport } from "./reports.js";
import type { RunLog } from "./run-log.js";
import { scrubText } from "./scrub.js";
import type { NightWatchStore } from "./store.js";

/** Investigations NightWatch will start for one incident before leaving it to an operator. */
export const MAX_AUTOPILOT_ATTEMPTS = 2;
export const DEFAULT_AUTOPILOT_TICK_MS = 30_000;

export type StartInvestigation = (
  incidentId: string,
) => Promise<{ ok: true; investigation: Investigation; done: Promise<void> } | { ok: false; status: number; error: string }>;

export interface AutopilotOptions {
  readonly store: NightWatchStore;
  readonly monitoring: MonitoringController;
  readonly runLog: RunLog;
  /** Starts an investigation exactly as the operator route does, with `requestedBy: "autopilot"`. */
  readonly startInvestigation: StartInvestigation;
  /** Where Morning Report Markdown files are written. */
  readonly reportsDir: string;
  readonly clock?: () => string;
  readonly tickMs?: number;
  readonly includeDemo?: boolean;
  readonly durationMinutes?: number;
  readonly intervalMinutes?: number;
  /** Facts from server startup recovery, recorded in the boot line. */
  readonly bootFacts?: Readonly<Record<string, unknown>>;
}

/**
 * Drives NightWatch without operator clicks: starts or resumes the monitoring session, investigates
 * eligible incidents one at a time, and writes the Morning Report when the session completes.
 *
 * It only observes, investigates (read-only, plan-only agents) and reports. It never approves,
 * applies, pushes or remediates anything; every recommendation still requires human approval.
 */
export class Autopilot {
  private timer: NodeJS.Timeout | null = null;
  private ticking: Promise<void> | null = null;
  private reporting: Promise<void> | null = null;
  private investigation: Promise<void> | null = null;

  constructor(private readonly options: AutopilotOptions) {}

  private now(): string {
    return this.options.clock ? this.options.clock() : new Date().toISOString();
  }

  private sessionId(): string | null {
    return this.options.store.read().monitoring?.id ?? null;
  }

  private log(event: Parameters<RunLog["safeAppend"]>[0]): void {
    this.options.runLog.safeAppend({ sessionId: this.sessionId(), ...event });
  }

  async boot(): Promise<void> {
    const { store, monitoring } = this.options;
    const before = store.read().monitoring;
    this.log({
      type: "boot",
      sessionStatus: before?.status ?? "none",
      storeRecoveredFrom: store.recoveredFrom,
      ...this.options.bootFacts,
    });

    if (before?.status === "completed" && !reportWritten(before.reportId, this.options.reportsDir)) {
      await this.writeReport(before.id);
    }

    const session = store.read().monitoring;
    if (session?.status === "interrupted") {
      const result = await monitoring.resume("nightwatch");
      if (result.ok) {
        const retry = result.session.cycles.find((cycle) => cycle.status === "interrupted");
        this.log({ type: "recovered", sessionId: result.session.id, interruptedCycle: retry ? retry.index + 1 : null, ...this.options.bootFacts });
      } else {
        this.log({ type: "blocked", reason: result.error });
      }
    } else if (!session) {
      const result = await monitoring.start(
        {
          ...(this.options.durationMinutes !== undefined ? { durationMinutes: this.options.durationMinutes } : {}),
          ...(this.options.intervalMinutes !== undefined ? { intervalMinutes: this.options.intervalMinutes } : {}),
        },
        "nightwatch",
      );
      if (!result.ok) this.log({ type: "blocked", reason: result.error });
    } else if (session.status !== "running") {
      // A paused or stopped session is an operator decision, and a completed one already has its report.
      this.log({ type: "blocked", reason: `The monitoring session is ${session.status}; the autopilot starts a session only when none exists.` });
    }

    this.timer = setInterval(() => void this.tick(), this.options.tickMs ?? DEFAULT_AUTOPILOT_TICK_MS);
    this.timer.unref();
    await this.tick();
  }

  /** Records monitoring progress and reacts to it; wired as the MonitoringController's `onEvent`. */
  onMonitoringEvent(event: MonitoringEvent): void {
    const { type, ...rest } = event;
    this.options.runLog.safeAppend({ type, ...rest });
    if (event.type === "cycle_succeeded") {
      for (const incidentId of event.incidentIds) this.options.runLog.safeAppend({ type: "incident", sessionId: event.sessionId, incidentId });
      if (event.incidentIds.length > 0) void this.tick();
    }
    if (event.type === "session_completed") void this.writeReport(event.sessionId);
  }

  /** One heartbeat: log liveness, finish an unreported session, and start at most one investigation. */
  tick(): Promise<void> {
    if (this.ticking) return this.ticking;
    this.ticking = this.runTick()
      .catch((error: unknown) => this.log({ type: "error", where: "tick", error: errorText(error) }))
      .finally(() => {
        this.ticking = null;
      });
    return this.ticking;
  }

  private async runTick(): Promise<void> {
    const data = this.options.store.read();
    const session = data.monitoring;
    this.log({
      type: "heartbeat",
      sessionStatus: session?.status ?? "none",
      cycles: session ? countBy(session.cycles.map((cycle) => cycle.status)) : {},
      openIncidents: data.incidents.filter((incident) => incident.status !== "resolved").length,
      investigationActive: this.investigation !== null || agentInvestigationActive(),
    });
    if (session?.status === "completed" && !reportWritten(session.reportId, this.options.reportsDir)) {
      await this.writeReport(session.id);
    }
    await this.investigateNext();
  }

  private async investigateNext(): Promise<void> {
    if (this.investigation || agentInvestigationActive()) return;
    const incident = nextEligibleIncident(this.options.store.read(), this.options.includeDemo === true);
    if (!incident) return;
    const attempt = appInvestigations(this.options.store.read(), incident.id).length + 1;
    const result = await this.options.startInvestigation(incident.id);
    if (!result.ok) {
      // A busy agent (409) is retried on the next tick; anything else is recorded.
      if (result.status !== 409) this.log({ type: "error", where: "investigate", incidentId: incident.id, error: result.error });
      return;
    }
    const investigationId = result.investigation.id;
    this.log({ type: "investigation_started", incidentId: incident.id, investigationId, attempt });
    this.investigation = result.done
      .then(() => {
        const record = this.options.store.read().investigations.find((entry) => entry.id === investigationId);
        if (record?.status === "completed") {
          this.log({ type: "investigation_completed", incidentId: incident.id, investigationId, recommendations: record.recommendations.length });
        } else {
          this.log({ type: "investigation_failed", incidentId: incident.id, investigationId, attempt, error: record?.error ?? "unknown" });
        }
      })
      .catch((error: unknown) => this.log({ type: "investigation_failed", incidentId: incident.id, investigationId, attempt, error: errorText(error) }))
      .finally(() => {
        this.investigation = null;
      });
  }

  /** Generates the session's Morning Report once and writes its Markdown to disk; safe to call repeatedly. */
  writeReport(sessionId: string): Promise<void> {
    if (this.reporting) return this.reporting;
    this.reporting = this.runReport(sessionId)
      .catch((error: unknown) => this.log({ type: "error", where: "report", error: errorText(error) }))
      .finally(() => {
        this.reporting = null;
      });
    return this.reporting;
  }

  private async runReport(sessionId: string): Promise<void> {
    const { store, reportsDir } = this.options;
    const session = store.read().monitoring;
    if (!session || session.id !== sessionId || session.status !== "completed") return;
    let report = session.reportId ? store.read().reports.find((entry) => entry.id === session.reportId) : undefined;
    if (!report) {
      const now = this.now();
      const elapsedHours = Math.ceil((Date.parse(now) - Date.parse(session.startedAt)) / 3_600_000);
      report = await generateMorningReport(store, {
        now,
        windowHours: Math.min(72, Math.max(1, elapsedHours)),
        onGenerated: (data, generated) => {
          if (data.monitoring?.id === sessionId) data.monitoring.reportId = generated.id;
        },
      });
    }
    const path = reportPath(reportsDir, report.id);
    if (existsSync(path)) return;
    writeFileDurably(path, report.markdown);
    this.log({ type: "report", reportId: report.id, path, summary: report.summary });
  }

  /** Lets the in-flight investigation finish recording, for tests and orderly shutdown. */
  async settled(): Promise<void> {
    await this.ticking;
    await this.investigation;
    await this.reporting;
  }

  dispose(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}

function appInvestigations(data: Readonly<StoreData>, incidentId: string): Investigation[] {
  return data.investigations.filter((entry) => entry.incidentId === incidentId && entry.origin === "nightwatch-app");
}

/** The oldest unresolved incident that has never been investigated, or whose earlier attempts failed. */
export function nextEligibleIncident(data: Readonly<StoreData>, includeDemo: boolean): Incident | undefined {
  return [...data.incidents]
    .filter((incident) => incident.status !== "resolved")
    .filter((incident) => includeDemo || !incident.isDemo)
    .filter(
      (incident) =>
        incident.investigationStatus === "none" ||
        (incident.investigationStatus === "failed" && appInvestigations(data, incident.id).length < MAX_AUTOPILOT_ATTEMPTS),
    )
    .sort((a, b) => a.firstDetectedAt.localeCompare(b.firstDetectedAt) || a.id.localeCompare(b.id))[0];
}

export function reportPath(reportsDir: string, reportId: string): string {
  return join(reportsDir, `${reportId}.md`);
}

function reportWritten(reportId: string | null | undefined, reportsDir: string): boolean {
  return typeof reportId === "string" && existsSync(reportPath(reportsDir, reportId));
}

function writeFileDurably(path: string, body: string): void {
  const directory = join(path, "..");
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temp = `${path}.${process.pid}.tmp`;
  const fd = openSync(temp, "w", 0o600);
  try {
    writeFileSync(fd, body, "utf8");
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temp, path);
}

function countBy(values: readonly string[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const value of values) counts[value] = (counts[value] ?? 0) + 1;
  return counts;
}

function errorText(error: unknown): string {
  return scrubText(error instanceof Error ? error.message : String(error)).slice(0, 500);
}
