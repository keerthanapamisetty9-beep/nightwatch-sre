import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdtemp, readFile, readlink, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { promisify } from "node:util";
import { compareCodeUnits } from "./compare.js";

const execFileAsync = promisify(execFile);

export interface CheckoutSnapshot {
  readonly head: string;
  readonly porcelain: string;
  readonly diff: string;
  readonly untrackedFingerprint: string;
  readonly ignoredFingerprint: string;
}

export interface TemporaryWorktree {
  readonly path: string;
  readonly parentPath: string;
  readonly expectedHead: string;
}

const GIT_SHA = /^[0-9a-f]{40}$/;

export function parseGitSha(value: unknown): string {
  if (typeof value !== "string") {
    throw new Error("Git revision must be a 40-character commit SHA.");
  }
  const sha = value.trim().toLowerCase();
  if (!GIT_SHA.test(sha)) {
    throw new Error("Git revision must be a 40-character commit SHA.");
  }
  return sha;
}

function isInsideRoot(root: string, candidate: string): boolean {
  const resolvedRoot = resolve(root);
  const resolvedCandidate = resolve(candidate);
  return resolvedCandidate === resolvedRoot || resolvedCandidate.startsWith(`${resolvedRoot}${sep}`);
}

async function gitText(root: string, args: readonly string[]): Promise<string> {
  const { stdout } = await execFileAsync("git", [...args], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return stdout;
}

function isRunsPath(relativePath: string): boolean {
  return relativePath === "runs" || relativePath.startsWith("runs/");
}

function porcelainWithoutRuns(porcelain: string): string {
  return porcelain
    .split("\n")
    .filter((line) => line.length > 0 && !isRunsPath(line.slice(3)))
    .join("\n");
}

async function listGitFiles(root: string, args: readonly string[]): Promise<string[]> {
  const stdout = await gitText(root, args);
  return stdout
    .split("\0")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0 && !isRunsPath(entry))
    .sort(compareCodeUnits);
}

async function fingerprintPaths(root: string, relativePaths: readonly string[]): Promise<string> {
  const hash = createHash("sha256");
  for (const relativePath of relativePaths) {
    hash.update(relativePath);
    hash.update("\0");
    const absolutePath = join(root, relativePath);
    try {
      const stats = await lstat(absolutePath);
      hash.update(String(stats.mode));
      hash.update("\0");
      hash.update(String(stats.size));
      hash.update("\0");
      if (stats.isSymbolicLink()) {
        hash.update("symlink\0");
        hash.update(await readlink(absolutePath));
      } else if (stats.isFile()) {
        hash.update("file\0");
        // Hash bytes for integrity only. File contents are never logged or returned.
        hash.update(await readFile(absolutePath));
      } else if (stats.isDirectory()) {
        hash.update("directory\0");
      } else {
        hash.update("other\0");
      }
    } catch {
      hash.update("missing\0");
    }
    hash.update("\0");
  }
  return hash.digest("hex");
}

export async function snapshotCheckout(root = resolve(".")): Promise<CheckoutSnapshot> {
  const [head, porcelain, diff, untracked, ignored] = await Promise.all([
    gitText(root, ["rev-parse", "HEAD"]),
    gitText(root, ["status", "--porcelain=v1", "-uall"]),
    gitText(root, ["diff", "--binary", "HEAD"]),
    listGitFiles(root, ["ls-files", "-o", "--exclude-standard", "-z"]),
    listGitFiles(root, ["ls-files", "-oi", "--exclude-standard", "-z"]),
  ]);
  return {
    head: head.trim(),
    porcelain: porcelainWithoutRuns(porcelain),
    diff,
    untrackedFingerprint: await fingerprintPaths(root, untracked),
    ignoredFingerprint: await fingerprintPaths(root, ignored),
  };
}

export function assertCheckoutUnchanged(
  before: CheckoutSnapshot,
  after: CheckoutSnapshot,
  label: string,
): void {
  const failures: string[] = [];
  if (before.head !== after.head) {
    failures.push("HEAD changed");
  }
  if (before.porcelain !== after.porcelain) {
    failures.push("working tree status changed");
  }
  if (before.diff !== after.diff) {
    failures.push("tracked file diff changed");
  }
  if (before.untrackedFingerprint !== after.untrackedFingerprint) {
    failures.push("untracked files changed");
  }
  if (before.ignoredFingerprint !== after.ignoredFingerprint) {
    failures.push("git-ignored files changed");
  }
  if (failures.length > 0) {
    throw new Error(`${label}: ${failures.join("; ")}.`);
  }
}

async function revisionIsPresent(repoRoot: string, revision: string): Promise<boolean> {
  try {
    await gitText(repoRoot, ["cat-file", "-e", `${revision}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

export async function ensureRevisionAvailable(options: {
  readonly repoRoot: string;
  readonly revision: string;
  readonly pullRequest: string;
  readonly fetchIfMissing?: boolean;
}): Promise<void> {
  const revision = parseGitSha(options.revision);
  if (await revisionIsPresent(options.repoRoot, revision)) {
    return;
  }
  if (options.fetchIfMissing === false) {
    throw new Error(`Required PR revision ${revision} is not available locally.`);
  }
  await gitText(options.repoRoot, ["fetch", "origin", `pull/${options.pullRequest}/head`]);
  const fetched = parseGitSha((await gitText(options.repoRoot, ["rev-parse", "FETCH_HEAD"])).trim());
  if (fetched !== revision) {
    throw new Error("Fetched pull-request head does not match the verified analysis revision.");
  }
  if (!(await revisionIsPresent(options.repoRoot, revision))) {
    throw new Error(`Required PR revision ${revision} is not available after fetch.`);
  }
}

export async function assertWorktreeHead(worktreePath: string, expectedHead: string): Promise<string> {
  const expected = parseGitSha(expectedHead);
  const actual = parseGitSha((await gitText(worktreePath, ["rev-parse", "HEAD"])).trim());
  if (actual !== expected) {
    throw new Error(`Worktree HEAD ${actual} does not match expected PR revision ${expected}.`);
  }
  const porcelain = (await gitText(worktreePath, ["status", "--porcelain=v1"])).trim();
  if (porcelain.length > 0) {
    throw new Error("Temporary PR worktree is not a clean detached checkout.");
  }
  return actual;
}

export async function createDetachedWorktree(options: {
  readonly repoRoot: string;
  readonly revision: string;
  readonly pullRequest: string;
  readonly fetchIfMissing?: boolean;
}): Promise<TemporaryWorktree> {
  const repoRoot = resolve(options.repoRoot);
  const revision = parseGitSha(options.revision);
  await ensureRevisionAvailable({
    repoRoot,
    revision,
    pullRequest: options.pullRequest,
    fetchIfMissing: options.fetchIfMissing,
  });

  const parentPath = await mkdtemp(join(tmpdir(), "nightwatch-pr-"));
  const worktreePath = join(parentPath, "checkout");
  if (isInsideRoot(repoRoot, parentPath) || isInsideRoot(repoRoot, worktreePath)) {
    await rm(parentPath, { recursive: true, force: true });
    throw new Error("Temporary PR worktree must be created outside the development checkout.");
  }

  try {
    await gitText(repoRoot, ["worktree", "add", "--detach", worktreePath, revision]);
    await assertWorktreeHead(worktreePath, revision);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    try {
      await removeTemporaryWorktree({ repoRoot, worktreePath, parentPath });
    } catch (cleanupError) {
      const cleanupReason = cleanupError instanceof Error ? cleanupError.message : String(cleanupError);
      throw new Error(
        `Failed to create verified PR worktree (${reason}). Leftover path: ${worktreePath}. Cleanup failed: ${cleanupReason}`,
      );
    }
    throw new Error(`Failed to create verified PR worktree: ${reason}`);
  }

  return { path: worktreePath, parentPath, expectedHead: revision };
}

export async function removeTemporaryWorktree(options: {
  readonly repoRoot: string;
  readonly worktreePath: string;
  readonly parentPath: string;
}): Promise<void> {
  const repoRoot = resolve(options.repoRoot);
  const worktreePath = resolve(options.worktreePath);
  const parentPath = resolve(options.parentPath);
  if (isInsideRoot(repoRoot, worktreePath) || isInsideRoot(repoRoot, parentPath)) {
    throw new Error(`Refusing to remove a worktree path inside the development checkout: ${worktreePath}`);
  }
  if (!worktreePath.startsWith(`${parentPath}${sep}`) && worktreePath !== parentPath) {
    throw new Error(`Refusing to remove unexpected worktree path: ${worktreePath}`);
  }

  try {
    await gitText(repoRoot, ["worktree", "remove", "--force", worktreePath]);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to remove temporary worktree. Leftover path: ${worktreePath}. ${reason}`);
  }

  try {
    await rm(parentPath, { recursive: true, force: true });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to remove temporary worktree parent. Leftover path: ${parentPath}. ${reason}`);
  }
}
