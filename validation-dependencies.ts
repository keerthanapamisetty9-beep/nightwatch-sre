import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, readdir, readFile, readlink, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export type DependencyProblemCode =
  | "missing_source"
  | "invalid_source"
  | "missing_lockfile"
  | "unsupported_lockfile"
  | "lockfile_out_of_sync"
  | "missing_installed_lockfile"
  | "missing_dependency"
  | "version_mismatch"
  | "extraneous_dependency"
  | "unsafe_entry"
  | "copy_failed";

export interface DependencyReport {
  /** `verified`: the copied tree matches the candidate's lockfile. `not_required`: the candidate declares none. */
  readonly status: "verified" | "not_required" | "rejected";
  readonly code: DependencyProblemCode | null;
  readonly problems: readonly string[];
  readonly lockfileSha256: string | null;
  /** Lockfile entries that must be installed, and how many optional (platform) entries were absent. */
  readonly requiredPackages: number;
  readonly absentOptionalPackages: number;
  /** Digest of every copied path, link target, and file body, so the exact tree used is on record. */
  readonly treeSha256: string | null;
  readonly copied: boolean;
}

export class DependencyError extends Error {
  constructor(
    readonly code: DependencyProblemCode,
    message: string,
    readonly problems: readonly string[] = [],
  ) {
    super(message);
    this.name = "DependencyError";
  }
}

interface LockEntry {
  readonly version?: string;
  readonly integrity?: string;
  readonly optional?: boolean;
  readonly link?: boolean;
}

const MANIFEST_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
const SECRET_NAME = /^(\.env(\..+)?|\.npmrc|\.netrc|\.git-credentials|id_rsa.*|id_ed25519.*|.*\.pem|.*\.p12|.*\.key)$/i;
const MAX_PROBLEMS = 20;

function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function sameMap(left: unknown, right: unknown): boolean {
  const a = asRecord(left);
  const b = asRecord(right);
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  return [...keys].every((key) => a[key] === b[key]);
}

async function readJson(path: string, label: string, missing: DependencyProblemCode): Promise<Record<string, unknown>> {
  let text: string;
  try {
    const info = await lstat(path);
    if (!info.isFile()) throw new Error("not a regular file");
    text = await readFile(path, "utf8");
  } catch {
    throw new DependencyError(missing, `${label} is missing.`);
  }
  try {
    return asRecord(JSON.parse(text));
  } catch {
    throw new DependencyError(missing, `${label} is not valid JSON.`);
  }
}

/** The packages the candidate's lockfile says must be installed, keyed by their node_modules path. */
async function candidateLock(clonePath: string): Promise<{ entries: Map<string, LockEntry>; sha: string } | null> {
  const manifest = await readJson(join(clonePath, "package.json"), "The candidate's package.json", "missing_lockfile");
  const declared = MANIFEST_SECTIONS.some((section) => Object.keys(asRecord(manifest[section])).length > 0);
  const lockPath = join(clonePath, "package-lock.json");
  const hasLock = await lstat(lockPath).then((info) => info.isFile(), () => false);
  if (!declared && !hasLock) {
    return null;
  }
  if (!hasLock) {
    throw new DependencyError("missing_lockfile", "The candidate declares dependencies but has no package-lock.json; validation never resolves dependencies itself.");
  }
  const raw = await readFile(lockPath, "utf8");
  const lock = await readJson(lockPath, "The candidate's package-lock.json", "missing_lockfile");
  const packages = asRecord(lock.packages);
  if (typeof lock.lockfileVersion !== "number" || lock.lockfileVersion < 2 || Object.keys(packages).length === 0) {
    throw new DependencyError("unsupported_lockfile", "The candidate's package-lock.json is not lockfileVersion 2 or 3.");
  }
  const root = asRecord(packages[""]);
  const drift = MANIFEST_SECTIONS.filter((section) => !sameMap(root[section], manifest[section]));
  if (drift.length > 0) {
    throw new DependencyError("lockfile_out_of_sync", `The candidate's package-lock.json does not match its package.json (${drift.join(", ")}).`);
  }
  const entries = new Map<string, LockEntry>();
  for (const [key, value] of Object.entries(packages)) {
    if (key === "") continue;
    if (!key.startsWith("node_modules/") || key.split("/").includes("..")) {
      throw new DependencyError("unsupported_lockfile", `The candidate's lockfile names a package outside node_modules: ${key}.`);
    }
    entries.set(key, asRecord(value) as LockEntry);
  }
  return { entries, sha: sha256(raw) };
}

/** Every package directory physically present, as lockfile-style keys (`node_modules/a`, `node_modules/@s/b/node_modules/c`). */
async function installedPackages(modulesDir: string, prefix = "node_modules"): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(modulesDir, { withFileTypes: true })) {
    if (entry.name === ".bin" || entry.name === ".package-lock.json") continue;
    if (entry.name.startsWith("@") && entry.isDirectory()) {
      for (const scoped of await readdir(join(modulesDir, entry.name), { withFileTypes: true })) {
        found.push(...(await packageAndNested(join(modulesDir, entry.name, scoped.name), `${prefix}/${entry.name}/${scoped.name}`)));
      }
      continue;
    }
    found.push(...(await packageAndNested(join(modulesDir, entry.name), `${prefix}/${entry.name}`)));
  }
  return found;
}

async function packageAndNested(path: string, key: string): Promise<string[]> {
  const nested = join(path, "node_modules");
  const hasNested = await lstat(nested).then((info) => info.isDirectory(), () => false);
  return [key, ...(hasNested ? await installedPackages(nested, `${key}/node_modules`) : [])];
}

/** Walks the copied tree: no special files, no secret-named files, no links that leave the tree. Returns its digest. */
async function auditTree(modulesDir: string): Promise<{ sha: string; problems: string[] }> {
  const hash = createHash("sha256");
  const problems: string[] = [];
  const root = await realpath(modulesDir);
  const walk = async (directory: string): Promise<void> => {
    // A fixed collation, so a runner with another locale computes the same digest.
    const entries = (await readdir(directory, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const entry of entries) {
      const path = join(directory, entry.name);
      const rel = relative(root, path);
      if (SECRET_NAME.test(entry.name)) problems.push(`${rel} has a credential-like name`);
      if (entry.isSymbolicLink()) {
        const target = await readlink(path);
        const resolved = resolve(dirname(path), target);
        if (isAbsolute(target) || !(resolved === root || resolved.startsWith(`${root}${sep}`))) {
          problems.push(`${rel} links outside the dependency tree`);
        }
        hash.update(`L\0${rel}\0${target}\0`);
      } else if (entry.isDirectory()) {
        hash.update(`D\0${rel}\0`);
        await walk(path);
      } else if (entry.isFile()) {
        hash.update(`F\0${rel}\0`);
        hash.update(await readFile(path));
      } else {
        problems.push(`${rel} is not a regular file, directory, or link`);
      }
    }
  };
  await walk(root);
  return { sha: hash.digest("hex"), problems };
}

/** The digest recorded as `treeSha256`, recomputed for a copy (for example on an isolated runner). */
export async function dependencyTreeDigest(modulesDir: string): Promise<{ sha256: string; problems: string[] }> {
  const audit = await auditTree(modulesDir);
  return { sha256: audit.sha, problems: audit.problems };
}

function reject(code: DependencyProblemCode, message: string, problems: readonly string[] = []): never {
  throw new DependencyError(code, message, problems.slice(0, MAX_PROBLEMS));
}

/**
 * Copies an operator-chosen, already-installed `node_modules` into the clone (copy-on-write), then proves the copy is
 * exactly what the candidate's own lockfile requires: same versions and integrity for every required package,
 * nothing extra, no links out of the tree, no credential-like files. Nothing is ever downloaded or installed.
 */
export async function prepareDependencies(clonePath: string, source: string | undefined): Promise<DependencyReport> {
  const empty = { requiredPackages: 0, absentOptionalPackages: 0, treeSha256: null, problems: [] as string[], code: null };
  const lock = await candidateLock(clonePath);
  if (lock === null) {
    return { status: "not_required", lockfileSha256: null, copied: false, ...empty };
  }
  if (source === undefined) {
    reject("missing_source", "The candidate needs dependencies, and no dependency source was provided; validation never installs from the network.");
  }
  if (!isAbsolute(source) || basename(source) !== "node_modules") {
    reject("invalid_source", "The dependency source must be an absolute path to a node_modules directory.");
  }
  const info = await lstat(source).catch(() => null);
  if (!info || info.isSymbolicLink() || !info.isDirectory()) {
    reject("invalid_source", "The dependency source is not a real directory.");
  }
  const realSource = await realpath(source);
  const realClone = await realpath(clonePath);
  if (realSource === realClone || realSource.startsWith(`${realClone}${sep}`)) {
    reject("invalid_source", "The dependency source cannot be inside the candidate clone.");
  }
  const target = join(clonePath, "node_modules");
  if (await lstat(target).then(() => true, () => false)) {
    reject("unsafe_entry", "The clone already has a node_modules entry.");
  }
  try {
    await execFileAsync("/bin/cp", ["-cR", realSource, target], { maxBuffer: 1024 * 1024 });
  } catch (error) {
    reject("copy_failed", `Copy-on-write copy of the dependency source failed: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`);
  }

  const installedLock = asRecord((await readJson(join(target, ".package-lock.json"), "The dependency source's node_modules/.package-lock.json", "missing_installed_lockfile")).packages);
  const problems: string[] = [];
  let required = 0;
  let absentOptional = 0;
  for (const [key, wanted] of lock.entries) {
    const have = asRecord(installedLock[key]) as LockEntry;
    if (installedLock[key] === undefined) {
      if (wanted.optional === true) {
        absentOptional += 1;
        continue;
      }
      problems.push(`missing ${key}@${wanted.version ?? "?"}`);
      continue;
    }
    required += 1;
    if (have.version !== wanted.version || have.integrity !== wanted.integrity || Boolean(have.link) !== Boolean(wanted.link)) {
      problems.push(`${key} is ${have.version ?? "?"}, the candidate's lockfile needs ${wanted.version ?? "?"}`);
      continue;
    }
    if (!wanted.link) {
      const manifest = await readJson(join(clonePath, key, "package.json"), `${key}/package.json`, "missing_dependency").catch(() => null);
      if (manifest?.version !== wanted.version) {
        problems.push(`${key} on disk is ${String(manifest?.version ?? "absent")}, the lockfile needs ${wanted.version ?? "?"}`);
      }
    }
  }
  const missing = problems.filter((problem) => problem.startsWith("missing ") || problem.includes("on disk is absent"));
  if (missing.length > 0) {
    reject("missing_dependency", `${missing.length} required dependencies are not installed in the source.`, missing);
  }
  if (problems.length > 0) {
    reject("version_mismatch", "The dependency source does not match the candidate's lockfile.", problems);
  }
  const extraneous = [
    ...Object.keys(installedLock).filter((key) => key !== "" && !lock.entries.has(key)),
    ...(await installedPackages(target)).filter((key) => !lock.entries.has(key)),
  ];
  if (extraneous.length > 0) {
    reject("extraneous_dependency", "The dependency source has packages the candidate's lockfile does not list.", [...new Set(extraneous)]);
  }
  const audit = await auditTree(target);
  if (audit.problems.length > 0) {
    reject("unsafe_entry", "The dependency tree has unsafe entries.", audit.problems);
  }
  return {
    status: "verified",
    code: null,
    problems: [],
    lockfileSha256: lock.sha,
    requiredPackages: required,
    absentOptionalPackages: absentOptional,
    treeSha256: audit.sha,
    copied: true,
  };
}
