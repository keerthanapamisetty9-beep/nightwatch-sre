import { randomUUID } from "node:crypto";
import { closeSync, copyFileSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import {
  emptyStore,
  type ActivityCategory,
  type ActivityEvent,
  type StoreData,
} from "./domain.js";

const MAX_ACTIVITY = 5000;
const MAX_RAW_EVENTS = 2000;
const MAX_FAILURES = 500;

export const DEFAULT_STORE_PATH = resolve("data", "nightwatch-store.json");

/**
 * Single-process JSON store. Every mutation runs on a serialized queue and is written with a
 * flushed temp-file + rename, keeping the previous version as `<path>.bak`, so neither a crash nor a
 * power loss leaves the store unloadable.
 */
export class NightWatchStore {
  private data: StoreData;
  private queue: Promise<unknown> = Promise.resolve();

  /** Set when the primary file was missing or unreadable and the store was rebuilt from `<path>.bak`. */
  readonly recoveredFrom: { readonly backup: string; readonly reason: string; readonly corruptCopy: string | null } | null;

  constructor(readonly path: string = DEFAULT_STORE_PATH) {
    removeStaleTemps(path);
    const backup = `${path}.bak`;
    const primary = readStoreFile(path);
    if (primary.ok) {
      this.data = primary.data;
      this.recoveredFrom = null;
      return;
    }
    if (primary.reason === "missing" && !existsSync(backup)) {
      this.data = emptyStore();
      this.recoveredFrom = null;
      return;
    }
    const fallback = readStoreFile(backup);
    if (!fallback.ok) {
      if (primary.reason === "unsupported") throw new Error(`Unsupported NightWatch store version in ${path}.`);
      throw new Error(`NightWatch store ${path} is unreadable (${primary.reason}) and its backup is unusable (${fallback.reason}).`);
    }
    let corruptCopy: string | null = null;
    if (primary.reason !== "missing") {
      corruptCopy = `${path}.corrupt-${new Date().toISOString().replace(/[:.]/g, "-")}`;
      renameSync(path, corruptCopy);
    }
    this.data = fallback.data;
    this.recoveredFrom = { backup, reason: primary.reason, corruptCopy };
  }

  read(): Readonly<StoreData> {
    return this.data;
  }

  mutate<T>(fn: (data: StoreData) => T): Promise<T> {
    const next = this.queue.then(() => {
      const draft = structuredClone(this.data);
      const result = fn(draft);
      trim(draft);
      this.persist(draft);
      this.data = draft;
      return result;
    });
    this.queue = next.catch(() => undefined);
    return next;
  }

  private persist(data: StoreData): void {
    const directory = dirname(this.path);
    mkdirSync(directory, { recursive: true });
    const temp = `${this.path}.${process.pid}.${randomUUID()}.tmp`;
    const fd = openSync(temp, "wx", 0o600);
    try {
      writeFileSync(fd, JSON.stringify(data, null, 2), "utf8");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    if (existsSync(this.path)) copyFileSync(this.path, `${this.path}.bak`);
    renameSync(temp, this.path);
    fsyncDirectory(directory);
  }
}

type StoreRead = { ok: true; data: StoreData } | { ok: false; reason: "missing" | "unparseable" | "unsupported" };

function readStoreFile(path: string): StoreRead {
  if (!existsSync(path)) return { ok: false, reason: "missing" };
  let parsed: Partial<StoreData>;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<StoreData>;
  } catch {
    return { ok: false, reason: "unparseable" };
  }
  if (parsed === null || typeof parsed !== "object" || parsed.version !== 1) return { ok: false, reason: "unsupported" };
  return { ok: true, data: { ...emptyStore(), ...parsed } as StoreData };
}

function removeStaleTemps(path: string): void {
  const directory = dirname(path);
  if (!existsSync(directory)) return;
  const prefix = `${basename(path)}.`;
  for (const name of readdirSync(directory)) {
    if (name.startsWith(prefix) && name.endsWith(".tmp")) rmSync(join(directory, name), { force: true });
  }
}

function fsyncDirectory(directory: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(directory, "r");
    fsyncSync(fd);
  } catch {
    // Some filesystems refuse fsync on directories; the file itself is already flushed.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function trim(data: StoreData): void {
  if (data.activity.length > MAX_ACTIVITY) {
    data.activity.splice(0, data.activity.length - MAX_ACTIVITY);
  }
  if (data.rawEvents.length > MAX_RAW_EVENTS) {
    data.rawEvents.splice(0, data.rawEvents.length - MAX_RAW_EVENTS);
  }
  if (data.ingestionFailures.length > MAX_FAILURES) {
    data.ingestionFailures.splice(0, data.ingestionFailures.length - MAX_FAILURES);
  }
}

export function recordActivity(
  data: StoreData,
  event: {
    readonly at: string;
    readonly category: ActivityCategory;
    readonly source: string;
    readonly message: string;
    readonly incidentId?: string | null;
    readonly serviceId?: string | null;
    readonly investigationId?: string | null;
    readonly isDemo?: boolean;
  },
): ActivityEvent {
  const entry: ActivityEvent = {
    id: `evt_${randomUUID()}`,
    at: event.at,
    category: event.category,
    source: event.source,
    message: event.message,
    incidentId: event.incidentId ?? null,
    serviceId: event.serviceId ?? null,
    investigationId: event.investigationId ?? null,
    isDemo: event.isDemo ?? false,
  };
  data.activity.push(entry);
  return entry;
}
