import { loadLocalEnv, redactSecrets } from "./credentials.js";
import {
  ApprovalRejectedError,
  HUMAN_CONFIRMATION,
  consumeApproval,
  createHumanApproval,
  promptHumanConfirmation,
  verifyApproval,
} from "./approvals.js";
import { writeApprovalEvidence } from "./evidence.js";
import { createPatchApproval, loadPatchBinding, readRunFile } from "./patch-approvals.js";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { stdin, stdout } from "node:process";

const MAX_PATCH_BYTES = 512 * 1024;

function argValue(argv: readonly string[], name: string): string | undefined {
  const index = argv.indexOf(name);
  if (index < 0) {
    return undefined;
  }
  return argv[index + 1];
}

function argValues(argv: readonly string[], name: string): string[] {
  const values: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === name && typeof argv[index + 1] === "string") {
      values.push(argv[index + 1] as string);
    }
  }
  return values;
}

function usage(): string {
  return [
    "Human approval commands:",
    "  create --actor <name> --task <exact task> --worktree-id <id> --scope <scope> [--ttl-seconds 3600]",
    `  create requires an interactive terminal and a typed confirmation: ${HUMAN_CONFIRMATION}`,
    "  check --id <approval_id> --task <exact task> --worktree-id <id> --scope <scope>",
    "  consume --id <approval_id> --task <exact task> --worktree-id <id> --scope <scope>",
    "  create-patch --actor <name> --coding-evidence <runs/...-sonar-coding-workflow.jsonl> [--ttl-seconds 3600]",
    "  create-patch binds the approval to the patch hash, Sonar issue, revision, files, and coding run, and needs the same typed confirmation.",
    "Omega and Tirion cannot create approvals. Apply execution is not part of this command.",
  ].join("\n");
}

function assertInteractiveCreate(): void {
  if (stdin.isTTY !== true || stdout.isTTY !== true) {
    throw new ApprovalRejectedError(
      "not_human",
      "Approval creation requires an interactive human terminal. Omega and Tirion cannot approve apply mode.",
    );
  }
}

async function main(): Promise<void> {
  loadLocalEnv();
  const argv = process.argv.slice(2);
  const command = argv[0];
  if (!command || command === "--help" || command === "help") {
    console.log(usage());
    return;
  }

  try {
    if (command === "create") {
      assertInteractiveCreate();
      const confirmation = await promptHumanConfirmation();
      const record = await createHumanApproval({
        actor: argValue(argv, "--actor") ?? "",
        createdBy: "human",
        humanConfirmation: confirmation,
        task: argValue(argv, "--task") ?? "",
        worktreeId: argValue(argv, "--worktree-id") ?? "",
        scope: argValues(argv, "--scope"),
        ttlSeconds: argValue(argv, "--ttl-seconds")
          ? Number(argValue(argv, "--ttl-seconds"))
          : undefined,
      });
      const evidencePath = await writeApprovalEvidence({
        event: "approval.created",
        approvalId: record.id,
        actor: record.actor,
        createdBy: record.createdBy,
        task: record.task,
        worktreeId: record.worktreeId,
        scope: record.scope,
        expiresAt: record.expiresAt,
        consumed: false,
      });
      console.log(
        redactSecrets(
          JSON.stringify(
            {
              status: "created",
              approvalId: record.id,
              actor: record.actor,
              worktreeId: record.worktreeId,
              scope: record.scope,
              expiresAt: record.expiresAt,
              evidencePath,
            },
            null,
            2,
          ),
        ),
      );
      return;
    }

    if (command === "create-patch") {
      assertInteractiveCreate();
      const evidence = argValue(argv, "--coding-evidence");
      if (!evidence) {
        throw new ApprovalRejectedError("invalid_request", "create-patch needs --coding-evidence <sonar-coding-workflow evidence path>.");
      }
      const loaded = await loadPatchBinding(resolve(evidence));
      const { binding } = loaded;
      const patch = await readRunFile(loaded.patchPath, MAX_PATCH_BYTES);
      if (createHash("sha256").update(patch.text, "utf8").digest("hex") !== binding.patchSha256) {
        throw new ApprovalRejectedError(
          "mismatched",
          "The patch file no longer matches the hash recorded by the coding run; nothing was approved.",
        );
      }
      console.log(
        [
          "You are approving ONE local apply-and-validate run of this exact patch (no push, pull request, merge, or deploy):",
          `  repository:    ${binding.repository} pull request ${binding.pullRequest}`,
          `  revision:      ${binding.revision}`,
          `  Sonar issue:   ${binding.issueKey} (${binding.rule})`,
          `  allowed files: ${binding.allowedFiles.join(", ")}`,
          `  coding run:    ${binding.codingRunId}`,
          `  patch sha256:  ${binding.patchSha256}`,
          `  review patch:  ${loaded.patchPath}`,
        ].join("\n"),
      );
      const confirmation = await promptHumanConfirmation();
      const record = await createPatchApproval({
        actor: argValue(argv, "--actor") ?? "",
        humanConfirmation: confirmation,
        binding,
        ...(argValue(argv, "--ttl-seconds") ? { ttlSeconds: Number(argValue(argv, "--ttl-seconds")) } : {}),
      });
      const evidencePath = await writeApprovalEvidence({
        event: "approval.created",
        approvalId: record.id,
        actor: record.actor,
        createdBy: record.createdBy,
        task: record.task,
        worktreeId: record.worktreeId,
        scope: record.scope,
        expiresAt: record.expiresAt,
        consumed: false,
      });
      console.log(
        redactSecrets(
          JSON.stringify(
            { status: "created", approvalId: record.id, patchSha256: binding.patchSha256, expiresAt: record.expiresAt, evidencePath },
            null,
            2,
          ),
        ),
      );
      return;
    }

    if (command === "check" || command === "consume") {
      const lookup = {
        approvalId: argValue(argv, "--id") ?? "",
        task: argValue(argv, "--task") ?? "",
        worktreeId: argValue(argv, "--worktree-id") ?? "",
        scope: argValues(argv, "--scope"),
      };
      const result =
        command === "consume" ? await consumeApproval(lookup) : await verifyApproval(lookup);
      const evidencePath = await writeApprovalEvidence({
        event: command === "consume" ? "approval.consumed" : "approval.verified",
        approvalId: result.record.id,
        actor: result.record.actor,
        createdBy: result.record.createdBy,
        task: result.record.task,
        worktreeId: result.record.worktreeId,
        scope: result.record.scope,
        expiresAt: result.record.expiresAt,
        consumed: result.consumed,
      });
      console.log(
        redactSecrets(
          JSON.stringify(
            {
              status: command === "consume" ? "consumed" : "verified",
              approvalId: result.record.id,
              worktreeId: result.record.worktreeId,
              scope: result.record.scope,
              consumed: result.consumed,
              evidencePath,
            },
            null,
            2,
          ),
        ),
      );
      return;
    }

    throw new ApprovalRejectedError("invalid_request", `Unknown approval command: ${command}`);
  } catch (error) {
    const rejection =
      error instanceof ApprovalRejectedError
        ? error
        : new ApprovalRejectedError("storage", error instanceof Error ? error.message : String(error));
    const evidencePath = await writeApprovalEvidence({
      event: "approval.rejected",
      approvalId: rejection.approvalId,
      code: rejection.code,
      reason: rejection.message,
      consumed: false,
    });
    console.error(redactSecrets(rejection.message));
    console.error(`Rejection evidence: ${evidencePath}`);
    process.exitCode = 1;
  }
}

await main();
