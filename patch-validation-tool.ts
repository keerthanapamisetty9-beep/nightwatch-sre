import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  createProviderFromModel,
  FileTraceSink,
  jsonObjectSchema,
  OmegaRuntime,
  ProviderRegistry,
  SkillRegistry,
  tool,
  ToolRegistry,
  type AgentSpec,
  type JsonObject,
  type ModelProvider,
  type ToolDefinition,
} from "@future-agi/omega-core";
import baseAgent from "./omega.agent.json" with { type: "json" };
import { containsSecret, loadLocalEnv, redactSecrets } from "./credentials.js";
import { assertEvidenceHasNoSecrets } from "./evidence.js";
import {
  REQUIRED_VALIDATION_SCRIPTS,
  validateApprovedPatch,
  type PatchValidationRequest,
  type PatchValidationResult,
} from "./patch-validation.js";
import { runsDir, runsPath } from "./run-paths.js";
import { sonarGet } from "./sonar-tools.js";
import { DEFAULT_RUNNER_CONFIG_PATH, discoverTrustedRunner, isolatedRunnerEnvironment, type RunnerDiscovery } from "./isolated-runner.js";

export const PATCH_VALIDATION_TOOL_NAME = "validate_tirion_patch";
export const ISOLATED_VALIDATION_TOOL_NAME = "validate_tirion_patch_in_isolated_runner";
export const PATCH_VALIDATION_AGENT_ID = "nightwatch-patch-validation";
export const PATCH_VALIDATION_TOOL_TIMEOUT_MS = 60 * 60_000;

export type PatchValidationToolOutcome =
  | (PatchValidationResult & { readonly approvalCommand: string | null })
  | {
      readonly status: "refused" | "unavailable";
      readonly reason: string;
      readonly pushed: false;
      readonly prOpened: false;
      readonly merged: false;
      readonly deployed: false;
    };

export interface PatchValidationToolOptions extends PatchValidationRequest {
  /** Injected validator (tests); defaults to {@link validateApprovedPatch}. */
  readonly validate?: (request: PatchValidationRequest) => Promise<PatchValidationResult>;
}

export interface PatchValidationSessionState {
  calls: number;
  readonly toolsCalled: string[];
  readonly outcomes: PatchValidationToolOutcome[];
}

let activeValidations = 0;

export function activePatchValidationCount(): number {
  return activeValidations;
}

function shellQuote(value: string): string {
  return /^[A-Za-z0-9_./:-]+$/.test(value) ? value : `'${value.replace(/'/g, "'\\''")}'`;
}

export function patchApprovalCommand(workflowEvidencePath: string): string {
  return `npm run approve -- create-patch --actor <your-name> --coding-evidence ${shellQuote(resolve(workflowEvidencePath))}`;
}

const annotations = {
  title: "Validate an approved Tirion patch",
  readOnly: false,
  destructive: false,
  idempotent: false,
  openWorld: false,
  risk: "medium" as const,
  approval: {
    mode: "never" as const,
    reason:
      "Applies a patch only after verifying and consuming a separate human approval bound to its exact hash, issue, revision, files, and coding run. It works in a disposable clone and cannot push, open pull requests, merge, or deploy.",
  },
  timeoutMs: PATCH_VALIDATION_TOOL_TIMEOUT_MS,
};

/**
 * One tool that applies and validates the operator-chosen patch. The model supplies nothing: the evidence, approval,
 * repository, revision, patch, and commands are all bound by the operator before the session starts.
 */
export function createPatchValidationTools(options: PatchValidationToolOptions): { tools: ToolDefinition[]; state: PatchValidationSessionState } {
  const { validate = validateApprovedPatch, ...request } = options;
  return boundValidationTool(
    PATCH_VALIDATION_TOOL_NAME,
    "Apply the operator-selected Tirion patch to a disposable clone and validate it, but only if a human has approved that exact patch. Takes no arguments. Returns the approval check, patch identity, applied files, each validation command's result, and the SonarQube status. Never pushes, opens a pull request, merges, or deploys. Can be called once per session.",
    request,
    validate,
  );
}

export interface IsolatedValidationToolOptions extends Omit<PatchValidationRequest, "environment"> {
  /** The operator's trusted runner (from {@link discoverTrustedRunner}); unavailable means every suite is blocked. */
  readonly runner: RunnerDiscovery;
  readonly validate?: (request: PatchValidationRequest) => Promise<PatchValidationResult>;
}

/**
 * The isolated-runner variant: the same operator-bound, single-use validation, but suites run only in the
 * operator's trusted runner. No local environment is ever used, whatever else is passed in.
 */
export function createIsolatedValidationTools(options: IsolatedValidationToolOptions): { tools: ToolDefinition[]; state: PatchValidationSessionState } {
  const { validate = validateApprovedPatch, runner, ...rest } = options;
  const { environment: _ignored, ...request } = rest as IsolatedValidationToolOptions & Pick<PatchValidationRequest, "environment">;
  return boundValidationTool(
    ISOLATED_VALIDATION_TOOL_NAME,
    "Validate the operator-selected, human-approved Tirion patch in the operator's trusted isolated macOS runner. Takes no arguments. The runner must pass preflight before the approval is used or any code leaves this Mac; every required suite must run there. Returns preflight checks, each suite's result, and the runner's verified evidence. Never pushes, opens a pull request, merges, or deploys. Can be called once per session.",
    { ...request, environment: isolatedRunnerEnvironment({ runner }) },
    validate,
  );
}

function boundValidationTool(
  name: string,
  description: string,
  request: PatchValidationRequest,
  validate: (request: PatchValidationRequest) => Promise<PatchValidationResult>,
): { tools: ToolDefinition[]; state: PatchValidationSessionState } {
  const state: PatchValidationSessionState = { calls: 0, toolsCalled: [], outcomes: [] };
  const terminal = (status: "refused" | "unavailable", reason: string): PatchValidationToolOutcome => ({
    status,
    reason,
    pushed: false,
    prOpened: false,
    merged: false,
    deployed: false,
  });

  async function run(input: JsonObject | undefined): Promise<PatchValidationToolOutcome> {
    if (state.calls > 0) {
      return terminal("refused", "This session has already validated its patch; approvals are single-use.");
    }
    const supplied = Object.keys(input ?? {}).filter((field) => field !== "callId");
    if (supplied.length > 0) {
      return terminal("refused", `The model may not supply ${supplied.join(", ")}; the patch, approval, repository, revision, runner, and commands are operator-bound.`);
    }
    if (activeValidations > 0) {
      return terminal("unavailable", "Another patch validation is still in progress; only one runs at a time.");
    }
    state.calls += 1;
    activeValidations += 1;
    try {
      const result = await validate(request);
      return { ...result, approvalCommand: result.status === "approval_required" ? patchApprovalCommand(request.workflowEvidencePath) : null };
    } finally {
      activeValidations -= 1;
    }
  }

  const validationTool = tool({
    name,
    description,
    inputSchema: jsonObjectSchema({}, { description: "No arguments; everything is bound by the operator." }),
    annotations,
    async execute(input) {
      state.toolsCalled.push(name);
      const outcome = await run(input);
      state.outcomes.push(outcome);
      return outcome as unknown as JsonObject;
    },
  });
  return { tools: [validationTool], state };
}

function instructions(toolName: string): string {
  return [
    "You validate one Tirion patch that the operator selected and a human may have approved.",
    `Call ${toolName} exactly once with no arguments, then report its result faithfully.`,
    "If it reports approval_required or approval_rejected, say that a human must approve the exact patch; never claim it was applied.",
    "Report validation as passed only if the tool's validation.status is passed, and SonarQube as passed only if sonar.status is passed.",
    "If validation.status is blocked, incomplete, or simulated, say the candidate is not validated and name each suite that did not pass and why.",
    "If the isolated runner is missing or failed preflight, say so and quote the reason; never suggest validating locally instead.",
    "You cannot push, open pull requests, merge, deploy, approve anything, or choose the runner.",
    'Finish with one JSON object: {"status": string, "validation": string, "sonar": string, "summary": string}.',
  ].join("\n");
}

export function buildPatchValidationAgentSpec(options: { readonly model?: string; readonly isolated?: boolean } = {}): AgentSpec {
  const base = baseAgent as unknown as AgentSpec;
  const toolName = options.isolated ? ISOLATED_VALIDATION_TOOL_NAME : PATCH_VALIDATION_TOOL_NAME;
  return {
    id: PATCH_VALIDATION_AGENT_ID,
    name: "NightWatch Patch Validation Agent",
    description: options.isolated
      ? "Validates a human-approved Tirion patch in the operator's trusted isolated runner and reports its verified evidence."
      : "Applies a human-approved Tirion patch in a disposable clone and reports local and SonarQube validation evidence.",
    instructions: instructions(toolName),
    model: options.model ?? base.model,
    ...(base.modalities ? { modalities: base.modalities } : {}),
    ...(base.guardrails ? { guardrails: base.guardrails } : {}),
    ...(base.sandbox ? { sandbox: base.sandbox } : {}),
    tools: [toolName],
    metadata: { pushAuthorized: false, mergeAuthorized: false, derivedFrom: base.id },
  };
}

export interface PatchValidationWorkflowOptions extends PatchValidationToolOptions {
  readonly provider?: ModelProvider;
  readonly model?: string;
  readonly maxTurns?: number;
  /** Validate in the operator's trusted isolated runner instead of locally; `environment` is then ignored. */
  readonly isolatedRunner?: RunnerDiscovery;
}

export interface PatchValidationWorkflowResult {
  readonly status: "completed" | "failed";
  readonly reason: string | null;
  readonly runId: string | null;
  readonly traceId: string | null;
  readonly validation: PatchValidationToolOutcome | null;
  readonly toolsCalled: readonly string[];
  readonly finalText: string | null;
  readonly evidencePath: string;
  readonly tracePath: string;
}

function reasonOf(error: unknown): string {
  return redactSecrets(error instanceof Error ? error.message : String(error));
}

/** One Omega run that asks for the operator-bound patch to be validated and records what happened. */
export async function runPatchValidationWorkflow(options: PatchValidationWorkflowOptions): Promise<PatchValidationWorkflowResult> {
  loadLocalEnv();
  const { provider, model, maxTurns, isolatedRunner, ...toolOptions } = options;
  const agent = buildPatchValidationAgentSpec({ ...(model ? { model } : {}), isolated: isolatedRunner !== undefined });
  if (!provider && agent.model === "echo") {
    throw new Error("Refusing to run the patch validation workflow with the echo model. Configure a hosted model.");
  }
  const { tools, state } = isolatedRunner
    ? createIsolatedValidationTools({ ...toolOptions, runner: isolatedRunner })
    : createPatchValidationTools(toolOptions);

  await mkdir(runsDir(), { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const tracePath = resolve(runsPath(`${stamp}-patch-validation-trace.json`));
  const evidencePath = resolve(runsPath(`${stamp}-patch-validation-workflow.jsonl`));
  const registry = new ToolRegistry();
  for (const definition of tools) {
    registry.register(definition);
  }
  const runtime = new OmegaRuntime({
    providers: new ProviderRegistry().register(provider ?? createProviderFromModel(agent.model)),
    tools: registry,
    skills: new SkillRegistry(),
    trace: new FileTraceSink(tracePath),
    maxTurns: maxTurns ?? 4,
  });

  let status: PatchValidationWorkflowResult["status"] = "completed";
  let reason: string | null = null;
  let runId: string | null = null;
  let traceId: string | null = null;
  let finalText: string | null = null;
  try {
    const output = await runtime.run(
      agent,
      {
        input: "Validate the operator-selected Tirion patch and report the evidence.",
        sessionId: "nightwatch-patch-validation",
        userId: "nightwatch-operator",
        workspaceId: "nightwatch-local",
      },
      { initialToolChoice: "required" },
    );
    runId = output.id;
    traceId = output.traceId;
    finalText = redactSecrets(typeof output.content === "string" ? output.content : JSON.stringify(output.content));
    if (output.stopReason) {
      status = "failed";
      reason = `Omega stopped before a complete answer (${output.stopReason}).`;
    }
  } catch (error) {
    status = "failed";
    reason = `Omega run failed: ${reasonOf(error)}`;
  }

  const validation = state.outcomes.at(-1) ?? null;
  const evidence = {
    type: "tirion.patch.validation.workflow",
    status,
    reason,
    runId,
    traceId,
    toolsCalled: state.toolsCalled,
    validation,
    tracePath,
    pushed: false,
    prOpened: false,
    merged: false,
    deployed: false,
  };
  const line = `${JSON.stringify(evidence)}\n`;
  if (containsSecret(line)) {
    throw new Error("Refusing to write patch validation workflow evidence: a credential value was detected.");
  }
  await writeFile(evidencePath, line, { encoding: "utf8", flag: "wx", mode: 0o600 });
  await assertEvidenceHasNoSecrets(evidencePath);
  return { status, reason, runId, traceId, validation, toolsCalled: [...state.toolsCalled], finalText, evidencePath, tracePath };
}

function flagValue(args: readonly string[], name: string): string | undefined {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (value === undefined || value.startsWith("--")) {
    throw new Error(`${name} needs a value.`);
  }
  return value;
}

async function main(): Promise<void> {
  try {
    const args = process.argv.slice(2);
    const workflowEvidencePath = flagValue(args, "--coding-evidence");
    if (!workflowEvidencePath) {
      throw new Error("--coding-evidence <runs/...-sonar-coding-workflow.jsonl> is required.");
    }
    const approvalId = flagValue(args, "--approval-id");
    if (args.includes("--scripts")) {
      throw new Error(`--scripts was removed: ${REQUIRED_VALIDATION_SCRIPTS.join(", ")} always run. Use --extra-scripts to add more.`);
    }
    const extraScripts = flagValue(args, "--extra-scripts");
    const dependencySource = flagValue(args, "--dependency-source");
    const isolatedRunner = args.includes("--isolated-runner")
      ? await discoverTrustedRunner(process.env.NIGHTWATCH_ISOLATED_RUNNER_CONFIG?.trim() || DEFAULT_RUNNER_CONFIG_PATH)
      : undefined;
    const result = await runPatchValidationWorkflow({
      ...(isolatedRunner ? { isolatedRunner } : {}),
      repoRoot: resolve("."),
      workflowEvidencePath: resolve(workflowEvidencePath),
      ...(approvalId ? { approvalId } : {}),
      ...(extraScripts ? { additionalScripts: extraScripts.split(",").map((entry) => entry.trim()) } : {}),
      ...(dependencySource ? { dependencySource: resolve(dependencySource) } : {}),
      ...(args.includes("--check-sonar") ? { sonar: { get: sonarGet } } : {}),
    });
    console.log(redactSecrets(JSON.stringify({ ...result, finalText: undefined }, null, 2)));
    if (result.status !== "completed") {
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(reasonOf(error));
    process.exitCode = 1;
  }
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  return typeof entry === "string" && pathToFileURL(resolve(entry)).href === import.meta.url;
}

if (isDirectRun()) {
  await main();
}
