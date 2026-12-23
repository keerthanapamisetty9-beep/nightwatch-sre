import { AsyncLocalStorage } from "node:async_hooks";
import { join } from "node:path";

export const DEFAULT_RUNS_DIR = "runs";

const scopedRunsDir = new AsyncLocalStorage<string>();

/**
 * Directory that receives run evidence, traces, latest pointers, and Tirion session state.
 * Production always uses `runs/`. A caller may scope a different directory for one async call
 * chain with `withRunsDir`; the scope is per call chain, so concurrent callers never share it.
 */
export function runsDir(): string {
  return scopedRunsDir.getStore() ?? DEFAULT_RUNS_DIR;
}

export function runsPath(name: string): string {
  return join(runsDir(), name);
}

export function withRunsDir<T>(directory: string, fn: () => Promise<T>): Promise<T> {
  if (directory.trim().length === 0) {
    throw new Error("withRunsDir requires a non-empty directory.");
  }
  return scopedRunsDir.run(directory, fn);
}
