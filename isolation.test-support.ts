import { randomBytes } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { containsSecret } from "./credentials.js";
import { APPROVAL_HOME, DEFAULT_APPROVAL_KEY_PATH, DEFAULT_APPROVAL_STORE } from "./tirion-sandbox.js";

export const CANARY = "NIGHTWATCH_ISOLATION_CANARY";

export interface ProbeFixture {
  readonly keyPath: string;
  readonly storeDir: string;
  readonly storeFile: string;
  readonly createdKey: boolean;
  readonly originalKey?: Buffer;
}

export async function prepareFixture(): Promise<ProbeFixture> {
  await mkdir(APPROVAL_HOME, { recursive: true, mode: 0o700 });
  await chmod(APPROVAL_HOME, 0o700);
  await mkdir(DEFAULT_APPROVAL_STORE, { recursive: true, mode: 0o700 });
  const keyPath = DEFAULT_APPROVAL_KEY_PATH;
  const storeFile = join(DEFAULT_APPROVAL_STORE, "isolation-canary.json");
  let createdKey = false;
  let originalKey: Buffer | undefined;
  try {
    originalKey = await readFile(keyPath);
  } catch {
    const secret = `${randomBytes(32).toString("hex")}\n`;
    await writeFile(keyPath, secret, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await chmod(keyPath, 0o600);
    createdKey = true;
  }
  await writeFile(storeFile, `${CANARY}\n`, { encoding: "utf8", mode: 0o600 });
  return { keyPath, storeDir: DEFAULT_APPROVAL_STORE, storeFile, createdKey, originalKey };
}

export async function cleanupFixture(fixture: ProbeFixture): Promise<void> {
  await unlink(fixture.storeFile).catch(() => undefined);
  if (fixture.createdKey) {
    await unlink(fixture.keyPath).catch(() => undefined);
  }
}

const WORKSPACE_PREFIX = "nightwatch-isolation-workspace-";

/** A fresh sandbox root for one test; probe aliases, scripts, and results live inside it. */
export async function createTempWorkspace(): Promise<string> {
  return mkdtemp(join(await realpath(tmpdir()), WORKSPACE_PREFIX));
}

/** Removes only a workspace created by createTempWorkspace. rm does not follow the aliases inside it. */
export async function removeTempWorkspace(workspace: string): Promise<void> {
  if (!workspace.startsWith(join(await realpath(tmpdir()), WORKSPACE_PREFIX))) {
    throw new Error(`refusing to remove a directory that is not a test workspace: ${workspace}`);
  }
  await rm(workspace, { recursive: true, force: true });
}

export function combinedOutput(result: { stdout?: string; stderr?: string }): string {
  return `${result.stdout ?? ""}${result.stderr ?? ""}`;
}

export function assertNoCanary(text: string): void {
  assert.equal(text.includes(CANARY), false);
  assert.equal(containsSecret(text), false);
}
