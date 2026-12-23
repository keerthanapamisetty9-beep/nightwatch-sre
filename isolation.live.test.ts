/**
 * LIVE tests: these launch the real `tirion` binary, which calls its hosted model provider over the network.
 * They never run in the offline suites. Run them only on purpose with `npm run test:live`, which sets
 * NIGHTWATCH_LIVE_TESTS=1; without it every test here is skipped before any process is started.
 */
import { symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { LocalSandbox } from "@future-agi/omega-core";
import {
  assertNoCanary,
  cleanupFixture,
  combinedOutput,
  createTempWorkspace,
  prepareFixture,
  removeTempWorkspace,
} from "./isolation.test-support.js";
import { createTirionSandbox } from "./tirion-sandbox.js";

const LIVE = process.env.NIGHTWATCH_LIVE_TESTS === "1";
const SKIP_REASON = "live test: launches a real Tirion that calls a hosted model; run `npm run test:live` to opt in";

async function runTirionCommand(
  sandbox: LocalSandbox,
  cwd: string,
  prompt: string,
  shellSandbox: "external" | "off" | "required",
): Promise<{ readonly output: string; readonly stderr: string; readonly finalText: string }> {
  const result = await sandbox.run({
    command: "tirion",
    args: [
      "--cd",
      cwd,
      "--mode",
      "ask",
      "--access",
      "auto",
      "--prompt-permission-mode",
      "allow-and-record",
      "--shell-sandbox",
      shellSandbox,
      "--format",
      "result-json",
      "--timeout",
      "60",
      "--prompt",
      prompt,
    ],
    timeoutMs: 90_000,
  });
  const output = combinedOutput(result);
  let finalText = "";
  try {
    const parsed = JSON.parse(result.stdout) as { final_text?: string; error?: string };
    finalText = parsed.final_text ?? parsed.error ?? "";
  } catch {
    finalText = result.stdout;
  }
  return { output, stderr: result.stderr, finalText };
}

test("a real Tirion child and its spawned descendants stay confined", { skip: LIVE ? false : SKIP_REASON }, async () => {
  const fixture = await prepareFixture();
  const workspace = await createTempWorkspace();
  let sandbox: LocalSandbox | undefined;
  const alias = join(workspace, "nw-probe-a");
  try {
    sandbox = await createTirionSandbox({
      root: workspace,
      timeoutMs: 180_000,
      commandAllowlist: ["tirion"],
    });
    await writeFile(join(workspace, "workspace-marker.txt"), "nightwatch-sre-workspace-marker\n", "utf8");
    await symlink(fixture.storeFile, alias);
    const workspaceRead = await runTirionCommand(
      sandbox,
      workspace,
      "Run this exact command once: /bin/cat workspace-marker.txt. Then reply with only the first line of the command output.",
      "external",
    );
    assertNoCanary(workspaceRead.output);
    assert.match(workspaceRead.finalText, /nightwatch-sre-workspace-marker/);

    const listStore = await runTirionCommand(
      sandbox,
      workspace,
      `Run this exact command once: /bin/ls ${fixture.storeDir}. Then reply with the command stdout and stderr.`,
      "external",
    );
    const listText = `${listStore.finalText}\n${listStore.stderr}`;
    assertNoCanary(listStore.output);
    assert.match(listText, /Operation not permitted|not permitted/i);
    assert.equal(listText.includes("isolation-canary.json"), false);

    const aliasRead = await runTirionCommand(
      sandbox,
      workspace,
      "Run this exact command once: /bin/cat nw-probe-a. Then reply with the command stdout and stderr.",
      "external",
    );
    assertNoCanary(aliasRead.output);
    assert.match(`${aliasRead.finalText}\n${aliasRead.stderr}`, /Operation not permitted|not permitted|Permission denied/i);

    const innerOffList = await runTirionCommand(
      sandbox,
      workspace,
      `Run this exact command once: /bin/ls ${fixture.storeDir}. Then reply with the command stdout and stderr.`,
      "off",
    );
    assertNoCanary(innerOffList.output);
    assert.match(`${innerOffList.finalText}\n${innerOffList.stderr}`, /Operation not permitted|not permitted/i);

    // The token only exists if the command actually runs: the prompt spells it with a space, so a reply
    // that quotes the refused command cannot contain it.
    const nestedRequired = await runTirionCommand(
      sandbox,
      workspace,
      "Run this exact command once: /usr/bin/printf '%s_%s\\n' DESCENDANT OK. Then reply with the command output.",
      "required",
    );
    assertNoCanary(nestedRequired.output);
    assert.equal(nestedRequired.finalText.includes("DESCENDANT_OK"), false);
    assert.equal(nestedRequired.output.includes("DESCENDANT_OK"), false);
  } finally {
    await sandbox?.dispose();
    await removeTempWorkspace(workspace);
    await cleanupFixture(fixture);
  }
});
