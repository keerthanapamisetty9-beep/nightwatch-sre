import { randomUUID } from "node:crypto";
import { formatDuration, settleBy } from "./deadline.js";
import type { MonitoringCycle, MonitoringSession, StoreData } from "./domain.js";
import { LIVE_MONITORING_FLAG } from "./feature-flags.js";
import { applySignals, fingerprintFor, type NormalizedSignal } from "./ingest.js";
import { scrubText } from "./investigations.js";
import { recordActivity, type NightWatchStore } from "./store.js";

export const DEFAULT_DURATION_MINUTES = 360;
export const DEFAULT_INTERVAL_MINUTES = 30;
export const MAX_CYCLE_ATTEMPTS = 2;
export const DEFAULT_CYCLE_TIMEOUT_MS = 10 * 60_000;

export class CycleTimeoutError extends Error {
  constructor(readonly timeoutMs: number) {
    super(`Monitoring cycle exceeded its ${formatDuration(timeoutMs)} limit and was abandoned.`);
    this.name = "CycleTimeoutError";
  }
}

export type MonitoringActor = "operator" | "nightwatch";

export type MonitoringEvent =
  | { readonly type: "session_started"; readonly sessionId: string; readonly actor: MonitoringActor }
  | { readonly type: "cycle_started"; readonly sessionId: string; readonly cycle: number; readonly attempt: number }
  | { readonly type: "cycle_succeeded"; readonly sessionId: string; readonly cycle: number; readonly summary: string; readonly incidentIds: readonly string[] }
  | { readonly type: "cycle_failed" | "cycle_timeout"; readonly sessionId: string; readonly cycle: number; readonly attempt: number; readonly error: string }
  | { readonly type: "session_completed"; readonly sessionId: string };

export interface CycleResult {
  readonly summary: string;
  readonly runId: string | null;
  readonly signals?: readonly NormalizedSignal[];
}

export type CycleRunner = (cycle: Readonly<MonitoringCycle>) => Promise<CycleResult>;

type Result<T> = { ok: true; session: T } | { ok: false; status: number; error: string };

/** Default cycle: one existing SonarCloud live-monitor run through Omega. */
export async function defaultCycleRunner(): Promise<CycleResult> {
  const { runLiveMonitor } = await import("../quickstart.js");
  const result = await runLiveMonitor();
  const gate = typeof result.qualityGate.qualityGate === "string" ? result.qualityGate.qualityGate : "unknown";
  const total = typeof result.issues.total === "number" ? result.issues.total : null;
  const signal = (state: "firing" | "resolved"): NormalizedSignal => ({
    title: "SonarCloud quality gate failing",
    description: "The SonarCloud quality gate reported ERROR. This is a code-quality signal, not a production outage.",
    source: "sonarcloud",
    category: "code-quality",
    severity: "warning",
    serviceName: "code:nightwatch-sre",
    environment: "main",
    alertKey: "sonar:quality-gate",
    state,
    occurredAt: new Date().toISOString(),
    labels: { qualityGate: gate },
    metrics: [],
    isDemo: false,
  });
  // A passing gate resolves the open quality-gate incident; with none open, ingestion ignores it.
  const signals: NormalizedSignal[] = gate === "ERROR" ? [signal("firing")] : gate === "OK" ? [signal("resolved")] : [];
  return {
    summary: `Quality gate ${gate}; ${total ?? "unknown"} unresolved issue(s)${result.kind === "recovered" ? "; recovered from model stream interruption" : ""}.`,
    runId: result.runId,
    signals,
  };
}

function buildSession(now: string, durationMinutes: number, intervalMinutes: number): MonitoringSession {
  const start = Date.parse(now);
  const count = Math.max(1, Math.floor(durationMinutes / intervalMinutes));
  const cycles: MonitoringCycle[] = Array.from({ length: count }, (_, index) => ({
    index,
    scheduledAt: new Date(start + index * intervalMinutes * 60_000).toISOString(),
    startedAt: null,
    endedAt: null,
    status: "pending",
    attempts: 0,
    summary: null,
    error: null,
    runId: null,
  }));
  return {
    id: `mon_${randomUUID()}`,
    status: "running",
    startedAt: now,
    endsAt: new Date(start + durationMinutes * 60_000).toISOString(),
    durationMinutes,
    intervalMinutes,
    cycles,
    lastSuccessAt: null,
    lastFailure: null,
    updatedAt: now,
  };
}

/**
 * Owns the single monitoring loop for this process. One timer, one in-flight cycle at a time;
 * completed cycles are never rerun and a server restart leaves the session interrupted until an
 * operator, or the autopilot when NIGHTWATCH_AUTOPILOT=1, explicitly resumes it. Each cycle is bounded
 * by `cycleTimeoutMs`; a timed-out cycle counts as a failed attempt.
 */
export class MonitoringController {
  private timer: NodeJS.Timeout | null = null;
  private inFlight: Promise<void> | null = null;

  constructor(
    private readonly store: NightWatchStore,
    private readonly options: {
      readonly runner?: CycleRunner;
      readonly now?: () => string;
      readonly tickMs?: number;
      readonly liveEnabled?: boolean;
      readonly cycleTimeoutMs?: number;
      readonly onEvent?: (event: MonitoringEvent) => void;
    } = {},
  ) {}

  private emit(event: MonitoringEvent): void {
    try {
      this.options.onEvent?.(event);
    } catch {
      // Observers (the run log) must never break a monitoring cycle.
    }
  }

  private now(): string {
    return this.options.now ? this.options.now() : new Date().toISOString();
  }

  get liveEnabled(): boolean {
    return this.options.runner !== undefined || this.options.liveEnabled === true;
  }

  async init(): Promise<void> {
    const session = this.store.read().monitoring;
    if (!session || session.status !== "running") return;
    const now = this.now();
    await this.store.mutate((data) => {
      const target = data.monitoring!;
      target.status = "interrupted";
      target.updatedAt = now;
      for (const cycle of target.cycles.filter((entry) => entry.status === "running")) {
        cycle.status = "interrupted";
        cycle.endedAt = now;
        cycle.error = "The NightWatch server stopped while this cycle was running.";
      }
      recordActivity(data, {
        at: now,
        category: "monitoring",
        source: "nightwatch",
        message: "Monitoring session interrupted by a server restart; resume it explicitly to continue",
      });
    });
  }

  session(): MonitoringSession | null {
    return this.store.read().monitoring;
  }

  async start(
    input: { readonly durationMinutes?: unknown; readonly intervalMinutes?: unknown } = {},
    actor: MonitoringActor = "operator",
  ): Promise<Result<MonitoringSession>> {
    if (!this.liveEnabled) {
      return {
        ok: false,
        status: 403,
        error: `Live monitoring is disabled. Set ${LIVE_MONITORING_FLAG}=1 on the server to allow monitoring cycles that call SonarCloud and the model provider.`,
      };
    }
    const duration = input.durationMinutes ?? DEFAULT_DURATION_MINUTES;
    const interval = input.intervalMinutes ?? DEFAULT_INTERVAL_MINUTES;
    if (typeof duration !== "number" || !Number.isInteger(duration) || duration < 1 || duration > 720) {
      return { ok: false, status: 400, error: "durationMinutes must be an integer between 1 and 720" };
    }
    if (typeof interval !== "number" || !Number.isInteger(interval) || interval < 1 || interval > duration) {
      return { ok: false, status: 400, error: "intervalMinutes must be an integer between 1 and durationMinutes" };
    }
    const existing = this.store.read().monitoring;
    if (existing && (existing.status === "running" || existing.status === "paused" || existing.status === "interrupted")) {
      return { ok: false, status: 409, error: `A monitoring session is already ${existing.status}; resume or stop it first` };
    }
    const now = this.now();
    const session = await this.store.mutate((data) => {
      data.monitoring = buildSession(now, duration, interval);
      recordActivity(data, {
        at: now,
        category: "monitoring",
        source: actor,
        message: `Monitoring session started: ${duration} minutes, every ${interval} minutes (${data.monitoring.cycles.length} cycles)`,
      });
      return structuredClone(data.monitoring);
    });
    this.emit({ type: "session_started", sessionId: session.id, actor });
    this.schedule();
    void this.tick();
    return { ok: true, session };
  }

  private async transition(
    allowed: readonly MonitoringSession["status"][],
    next: MonitoringSession["status"],
    message: string,
    actor: MonitoringActor = "operator",
  ): Promise<Result<MonitoringSession>> {
    const existing = this.store.read().monitoring;
    if (!existing) {
      return { ok: false, status: 404, error: "No monitoring session exists" };
    }
    if (!allowed.includes(existing.status)) {
      return { ok: false, status: 409, error: `Cannot ${message} a session that is ${existing.status}` };
    }
    const now = this.now();
    const session = await this.store.mutate((data) => {
      const target = data.monitoring!;
      target.status = next;
      target.updatedAt = now;
      recordActivity(data, { at: now, category: "monitoring", source: actor, message: `Monitoring session ${next === "running" ? "resumed" : next}` });
      return structuredClone(target);
    });
    return { ok: true, session };
  }

  async stop(): Promise<Result<MonitoringSession>> {
    const result = await this.transition(["running", "paused", "interrupted"], "stopped", "stop");
    if (result.ok) this.unschedule();
    return result;
  }

  async pause(): Promise<Result<MonitoringSession>> {
    const result = await this.transition(["running"], "paused", "pause");
    if (result.ok) this.unschedule();
    return result;
  }

  async resume(actor: MonitoringActor = "operator"): Promise<Result<MonitoringSession>> {
    if (!this.liveEnabled) {
      return { ok: false, status: 403, error: `Live monitoring is disabled. Set ${LIVE_MONITORING_FLAG}=1 on the server to resume.` };
    }
    const result = await this.transition(["paused", "interrupted"], "running", "resume", actor);
    if (result.ok) {
      this.schedule();
      void this.tick();
    }
    return result;
  }

  private schedule(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), this.options.tickMs ?? 30_000);
    this.timer.unref();
  }

  private unschedule(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  dispose(): void {
    this.unschedule();
  }

  /** Runs at most one due cycle. Concurrent calls share the in-flight cycle instead of starting another. */
  tick(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    this.inFlight = this.runDue().finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  private async runDue(): Promise<void> {
    const session = this.store.read().monitoring;
    if (!session || session.status !== "running") return;
    const now = this.now();
    const nowMs = Date.parse(now);
    const due = session.cycles.filter((cycle) => Date.parse(cycle.scheduledAt) <= nowMs);
    const candidate = due.at(-1);
    const afterEnd = nowMs >= Date.parse(session.endsAt);
    const runnable =
      !afterEnd &&
      candidate !== undefined &&
      (candidate.status === "pending" ||
        ((candidate.status === "failed" || candidate.status === "interrupted") && candidate.attempts < MAX_CYCLE_ATTEMPTS));

    await this.store.mutate((data) => {
      const target = data.monitoring!;
      for (const cycle of target.cycles) {
        const missed = afterEnd ? cycle.status === "pending" : cycle.status === "pending" && Date.parse(cycle.scheduledAt) <= nowMs && cycle.index !== candidate?.index;
        if (missed) {
          cycle.status = "skipped";
          cycle.summary = "Not run: the session was not running during this cycle's window.";
        }
      }
      if (afterEnd) {
        target.status = "completed";
        recordActivity(data, { at: now, category: "monitoring", source: "nightwatch", message: "Monitoring session completed" });
      }
      if (runnable) {
        const cycle = target.cycles[candidate.index]!;
        cycle.status = "running";
        cycle.attempts += 1;
        cycle.startedAt = now;
        cycle.endedAt = null;
        cycle.error = null;
        recordActivity(data, {
          at: now,
          category: "monitoring",
          source: "nightwatch",
          message: `Monitoring cycle ${cycle.index + 1}/${target.cycles.length} started (attempt ${cycle.attempts})`,
        });
      }
      target.updatedAt = now;
    });
    if (afterEnd) {
      this.unschedule();
      this.emit({ type: "session_completed", sessionId: session.id });
      return;
    }
    if (!runnable) return;

    const runner = this.options.runner ?? defaultCycleRunner;
    const cycleSnapshot = structuredClone(this.store.read().monitoring!.cycles[candidate.index]!);
    this.emit({ type: "cycle_started", sessionId: session.id, cycle: candidate.index, attempt: cycleSnapshot.attempts });
    const timeoutMs = this.options.cycleTimeoutMs ?? DEFAULT_CYCLE_TIMEOUT_MS;
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(new CycleTimeoutError(timeoutMs)), timeoutMs);
    deadline.unref();
    try {
      const result = await settleBy(runner(cycleSnapshot), controller.signal);
      const finished = this.now();
      const summary = await this.store.mutate((data) => {
        const cycle = this.cycleFor(data, session.id, candidate.index);
        if (!cycle) return null;
        cycle.status = "succeeded";
        cycle.endedAt = finished;
        cycle.summary = scrubText(result.summary).slice(0, 500);
        cycle.runId = result.runId;
        data.monitoring!.lastSuccessAt = finished;
        // A "resolved" notice only matters when it can close an open incident.
        const signals = (result.signals ?? []).filter(
          (signal) =>
            signal.state !== "resolved" ||
            data.incidents.some((incident) => incident.fingerprint === fingerprintFor(signal) && incident.status !== "resolved"),
        );
        const outcome =
          signals.length > 0
            ? applySignals(data, signals, { source: signals[0]!.source, payload: { monitoringCycle: cycle.index, runId: result.runId }, now: finished })
            : null;
        recordActivity(data, {
          at: finished,
          category: "monitoring",
          source: "nightwatch",
          message: `Monitoring cycle ${cycle.index + 1} succeeded: ${cycle.summary}`,
        });
        return { text: cycle.summary, incidentIds: (outcome?.results ?? []).map((entry) => entry.incidentId).filter((id) => id.length > 0) };
      });
      if (summary) this.emit({ type: "cycle_succeeded", sessionId: session.id, cycle: candidate.index, summary: summary.text, incidentIds: summary.incidentIds });
    } catch (error) {
      const finished = this.now();
      const timedOut = error instanceof CycleTimeoutError;
      const reason = scrubText(error instanceof Error ? error.message : String(error)).slice(0, 1000);
      const attempt = await this.store.mutate((data) => {
        const cycle = this.cycleFor(data, session.id, candidate.index);
        if (!cycle) return null;
        cycle.status = "failed";
        cycle.endedAt = finished;
        cycle.error = reason;
        data.monitoring!.lastFailure = { at: finished, error: reason };
        recordActivity(data, {
          at: finished,
          category: "failure",
          source: "nightwatch",
          message: `Monitoring cycle ${cycle.index + 1} ${timedOut ? "timed out" : "failed"} (attempt ${cycle.attempts}/${MAX_CYCLE_ATTEMPTS}): ${reason.slice(0, 200)}`,
        });
        return cycle.attempts;
      });
      if (attempt !== null) {
        this.emit({ type: timedOut ? "cycle_timeout" : "cycle_failed", sessionId: session.id, cycle: candidate.index, attempt, error: reason });
      }
    } finally {
      clearTimeout(deadline);
    }
  }

  private cycleFor(data: StoreData, sessionId: string, index: number): MonitoringCycle | undefined {
    return data.monitoring?.id === sessionId ? data.monitoring.cycles[index] : undefined;
  }
}
