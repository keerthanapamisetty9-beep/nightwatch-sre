/** Overall wall-clock bound for one app-triggered investigation, including any Tirion call. */
export const INVESTIGATION_DEADLINE_MS = 15 * 60_000;

export class InvestigationDeadlineError extends Error {
  constructor(readonly deadlineMs: number) {
    super(`Investigation exceeded its ${formatDuration(deadlineMs)} deadline and was stopped.`);
    this.name = "InvestigationDeadlineError";
  }
}

export function formatDuration(ms: number): string {
  if (ms >= 60_000 && ms % 60_000 === 0) return `${ms / 60_000}-minute`;
  if (ms >= 1_000 && ms % 1_000 === 0) return `${ms / 1_000}-second`;
  return `${ms} ms`;
}

/**
 * Settles with `work`, or rejects with `signal.reason` once `graceMs` has passed after the signal
 * aborts. The grace lets work that honours the signal fail with its own, more specific error first.
 * Work that ignores the signal keeps running, but its result is discarded.
 */
export function settleBy<T>(work: Promise<T>, signal: AbortSignal | undefined, graceMs = 0): Promise<T> {
  if (!signal) return work;
  return new Promise<T>((resolve, reject) => {
    let timer: NodeJS.Timeout | undefined;
    const onAbort = () => {
      timer = setTimeout(() => reject(signal.reason), graceMs);
    };
    work.then(
      (value) => {
        if (timer) clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        if (timer) clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  });
}
