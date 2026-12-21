import { jsonObjectSchema, tool, type JsonObject, type ToolDefinition } from "@future-agi/omega-core";

const PROJECT_KEY = "keerthanapamisetty9-beep_nightwatch-sre";
export const SONAR_PROJECT_KEY = PROJECT_KEY;
const SONAR_BASE_URL = "https://sonarcloud.io";
export const GITHUB_OWNER = "keerthanapamisetty9-beep";
export const GITHUB_REPO = "nightwatch-sre";
export const GITHUB_FULL_NAME = `${GITHUB_OWNER}/${GITHUB_REPO}`;
export const SONAR_ISSUE_PAGE_SIZE = 500;
const MAX_ISSUE_PAGES = 40;
const PULL_REQUEST_KEY = /^[1-9][0-9]*$/;
const GIT_SHA = /^[0-9a-f]{40}$/;

export type SonarFetch = (url: string, init?: RequestInit) => Promise<Response>;
let sonarFetch: SonarFetch = (url, init) => fetch(url, init);

export function setSonarFetchForTests(nextFetch?: SonarFetch): void {
  sonarFetch = nextFetch ?? ((url, init) => fetch(url, init));
}

export const SONAR_PR_COMMIT_SOURCE = "sonar.project_pull_requests.list.commit.sha";
export const GITHUB_PR_HEAD_SOURCE = "github.pulls.head.sha";

export interface VerifiedPullRequestRevision {
  readonly pullRequest: string;
  readonly sonarRevision: string;
  readonly githubHeadSha: string;
  readonly repository: string;
  readonly state: "open";
  readonly baseBranch: "main";
}

export class PullRequestRevisionMismatchError extends Error {
  readonly sonarCommitSha: string;
  readonly githubHeadSha: string;
  readonly sonarRevisionSource: typeof SONAR_PR_COMMIT_SOURCE;
  readonly githubRevisionSource: typeof GITHUB_PR_HEAD_SOURCE;

  constructor(sonarCommitSha: string, githubHeadSha: string) {
    super(
      `Sonar analysis revision does not match the GitHub pull-request head SHA. ` +
        `Sonar ${SONAR_PR_COMMIT_SOURCE}=${sonarCommitSha}; GitHub ${GITHUB_PR_HEAD_SOURCE}=${githubHeadSha}.`,
    );
    this.name = "PullRequestRevisionMismatchError";
    this.sonarCommitSha = sonarCommitSha;
    this.githubHeadSha = githubHeadSha;
    this.sonarRevisionSource = SONAR_PR_COMMIT_SOURCE;
    this.githubRevisionSource = GITHUB_PR_HEAD_SOURCE;
  }
}

export function pullRequestRevisionDiagnostics(error: unknown): Record<string, string> {
  if (error === null || typeof error !== "object") {
    return {};
  }
  const record = error as Record<string, unknown>;
  const diagnostics: Record<string, string> = {};
  for (const key of ["sonarCommitSha", "githubHeadSha", "sonarRevisionSource", "githubRevisionSource"] as const) {
    const value = record[key];
    if (typeof value === "string" && value.length > 0) {
      diagnostics[key] = value;
    }
  }
  return diagnostics;
}

export interface SonarIssueRecord {
  readonly key: unknown;
  readonly rule: unknown;
  readonly severity: unknown;
  readonly type: unknown;
  readonly message: unknown;
  readonly component: unknown;
  readonly line: unknown;
  readonly status: unknown;
}

export interface SonarIssuePage {
  readonly total?: unknown;
  readonly issues?: unknown;
}

export interface SonarRequestedContext {
  readonly scope: "main" | "pullRequest";
  readonly pullRequest: string | null;
}

export interface SonarQueryBinding {
  readonly pullRequest: string | null;
}

function parseGitSha(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label} must be a 40-character commit SHA.`);
  }
  const sha = value.trim().toLowerCase();
  if (!GIT_SHA.test(sha)) {
    throw new Error(`${label} must be a 40-character commit SHA.`);
  }
  return sha;
}

export async function sonarGet(path: string): Promise<any> {
  const token = process.env.SONAR_TOKEN;

  if (!token) {
    throw new Error("SONAR_TOKEN is not configured.");
  }

  const response = await sonarFetch(`${SONAR_BASE_URL}${path}`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(15000),
  });

  if (!response.ok) {
    throw new Error(`SonarQube API request failed (HTTP ${response.status}).`);
  }

  return response.json();
}

async function githubGet(path: string): Promise<any> {
  const response = await sonarFetch(`https://api.github.com${path}`, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "nightwatch-sre-investigate",
    },
    signal: AbortSignal.timeout(15000),
  });

  if (!response.ok) {
    throw new Error(`GitHub API request failed (HTTP ${response.status}).`);
  }

  return response.json();
}

export function buildProjectAnalysesPath(pullRequest: string): string {
  const key = parsePullRequestKey(pullRequest);
  return `/api/project_analyses/search?project=${encodeURIComponent(PROJECT_KEY)}&pullRequest=${encodeURIComponent(key)}&ps=1`;
}

export function buildProjectPullRequestsPath(): string {
  return `/api/project_pull_requests/list?project=${encodeURIComponent(PROJECT_KEY)}`;
}

export function buildGithubPullRequestPath(pullRequest: string): string {
  const key = parsePullRequestKey(pullRequest);
  return `/repos/${GITHUB_OWNER}/${GITHUB_REPO}/pulls/${encodeURIComponent(key)}`;
}

function repoFullName(value: unknown): string | null {
  const record = asRecord(value);
  const fullName = record?.full_name;
  return typeof fullName === "string" && fullName.trim().length > 0 ? fullName.trim() : null;
}

function readGithubPullRequest(data: unknown, pullRequest: string): {
  readonly number: string;
  readonly state: string;
  readonly baseBranch: string;
  readonly headSha: string;
  readonly headBranch: string;
  readonly baseRepo: string;
  readonly headRepo: string;
} {
  const record = asRecord(data);
  if (!record) {
    throw new Error("GitHub pull-request response is not an object.");
  }
  const number = parsePullRequestKey(record.number);
  if (number !== pullRequest) {
    throw new Error("GitHub pull-request number does not match the requested pull request.");
  }
  const state = typeof record.state === "string" ? record.state : "";
  if (state !== "open") {
    throw new Error("GitHub pull request is not open.");
  }
  const base = asRecord(record.base);
  const head = asRecord(record.head);
  const baseBranch = typeof base?.ref === "string" ? base.ref : "";
  if (baseBranch !== "main") {
    throw new Error("GitHub pull request does not target main.");
  }
  const baseRepo = repoFullName(base?.repo);
  const headRepo = repoFullName(head?.repo);
  if (baseRepo !== GITHUB_FULL_NAME || headRepo !== GITHUB_FULL_NAME) {
    throw new Error("GitHub pull request repository is not the expected NightWatch SRE repository.");
  }
  const headBranch = typeof head?.ref === "string" ? head.ref.trim() : "";
  if (headBranch.length === 0) {
    throw new Error("GitHub pull request is missing the head branch.");
  }
  return {
    number,
    state,
    baseBranch,
    headSha: parseGitSha(head?.sha, "GitHub pull-request head SHA"),
    headBranch,
    baseRepo,
    headRepo,
  };
}

function readSonarListedPullRequest(data: unknown, pullRequest: string): {
  readonly key: string;
  readonly branch: string;
  readonly commitSha: string;
} {
  const record = asRecord(data);
  if (!record) {
    throw new Error("Sonar pull-request list response is not an object.");
  }
  if (!Array.isArray(record.pullRequests)) {
    throw new Error("Sonar pull-request list response is missing pullRequests.");
  }
  const matches: Record<string, unknown>[] = [];
  for (const item of record.pullRequests) {
    const entry = asRecord(item);
    const key = entry?.key;
    if (!entry || (typeof key !== "string" && typeof key !== "number")) {
      continue;
    }
    if (parsePullRequestKey(key) === pullRequest) {
      matches.push(entry);
    }
  }
  if (matches.length === 0) {
    throw new Error("Sonar did not confirm that the analysis revision belongs to the requested pull request.");
  }
  if (matches.length > 1) {
    throw new Error("Sonar pull-request list returned ambiguous entries for the requested pull request.");
  }
  const entry = matches[0]!;
  const listedKey = parsePullRequestKey(entry.key);
  if (listedKey !== pullRequest) {
    throw new Error("Sonar pull-request list key does not match the requested pull request.");
  }
  const branch = typeof entry.branch === "string" ? entry.branch.trim() : "";
  if (branch.length === 0) {
    throw new Error("Sonar pull-request entry is missing the analyzed branch.");
  }
  const commit = asRecord(entry.commit);
  if (!commit || commit.sha === undefined || commit.sha === null || commit.sha === "") {
    throw new Error("Sonar pull-request entry is missing the analyzed commit SHA.");
  }
  return {
    key: listedKey,
    branch,
    commitSha: parseGitSha(commit.sha, "Sonar pull-request commit SHA"),
  };
}

export async function resolveVerifiedPullRequestRevision(pullRequest: string): Promise<VerifiedPullRequestRevision> {
  const key = parsePullRequestKey(pullRequest);
  const [listed, github] = await Promise.all([
    sonarGet(buildProjectPullRequestsPath()),
    githubGet(buildGithubPullRequestPath(key)),
  ]);
  const sonarPr = readSonarListedPullRequest(listed, key);
  const githubPr = readGithubPullRequest(github, key);
  if (sonarPr.branch !== githubPr.headBranch) {
    throw new Error(
      `Sonar pull-request branch does not match the GitHub pull-request head branch. ` +
        `Sonar branch=${sonarPr.branch}; GitHub head.ref=${githubPr.headBranch}.`,
    );
  }
  if (sonarPr.commitSha !== githubPr.headSha) {
    throw new PullRequestRevisionMismatchError(sonarPr.commitSha, githubPr.headSha);
  }
  return {
    pullRequest: key,
    sonarRevision: sonarPr.commitSha,
    githubHeadSha: githubPr.headSha,
    repository: GITHUB_FULL_NAME,
    state: "open",
    baseBranch: "main",
  };
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function mapIssue(issue: any): SonarIssueRecord {
  return {
    key: issue.key,
    rule: issue.rule,
    severity: issue.severity,
    type: issue.type,
    message: issue.message,
    component: issue.component,
    line: issue.line,
    status: issue.status,
  };
}

export function parsePullRequestKey(value: unknown): string {
  if (typeof value !== "string" && typeof value !== "number") {
    throw new Error("pullRequest must be a positive integer pull-request id.");
  }
  const key = String(value).trim();
  if (!PULL_REQUEST_KEY.test(key)) {
    throw new Error("pullRequest must be a positive integer pull-request id.");
  }
  return key;
}

export function bindSonarQueryContext(pullRequest?: string): SonarQueryBinding {
  if (pullRequest === undefined) {
    return { pullRequest: null };
  }
  return { pullRequest: parsePullRequestKey(pullRequest) };
}

export function requestedSonarContext(binding: SonarQueryBinding): SonarRequestedContext {
  if (binding.pullRequest === null) {
    return { scope: "main", pullRequest: null };
  }
  return { scope: "pullRequest", pullRequest: binding.pullRequest };
}

export function parseOptionalPullRequestFlag(argv: readonly string[]): string | undefined {
  let found: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === undefined) {
      continue;
    }
    if (arg === "--pull-request") {
      if (found !== undefined) {
        throw new Error("Duplicate --pull-request flag.");
      }
      const value = argv[index + 1];
      if (value === undefined || value.startsWith("-")) {
        throw new Error("--pull-request requires a positive integer pull-request id.");
      }
      found = parsePullRequestKey(value);
      index += 1;
      continue;
    }
    if (arg.startsWith("--pull-request=")) {
      if (found !== undefined) {
        throw new Error("Duplicate --pull-request flag.");
      }
      found = parsePullRequestKey(arg.slice("--pull-request=".length));
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }
  return found;
}

export function buildQualityGatePath(pullRequest: string | null): string {
  const path = `/api/qualitygates/project_status?projectKey=${encodeURIComponent(PROJECT_KEY)}`;
  if (pullRequest === null) {
    return path;
  }
  return `${path}&pullRequest=${encodeURIComponent(parsePullRequestKey(pullRequest))}`;
}

export function buildIssueSearchPath(page: number, pageSize: number, pullRequest: string | null): string {
  const path =
    `/api/issues/search?componentKeys=${encodeURIComponent(PROJECT_KEY)}` +
    `&resolved=false&ps=${pageSize}&p=${page}`;
  if (pullRequest === null) {
    return path;
  }
  return `${path}&pullRequest=${encodeURIComponent(parsePullRequestKey(pullRequest))}`;
}

export function readServerConfirmedPullRequest(data: unknown): string | null {
  const record = asRecord(data);
  if (!record) {
    return null;
  }
  const direct = record.pullRequest;
  if (typeof direct === "string" && direct.trim().length > 0) {
    return direct.trim();
  }
  if (typeof direct === "number" && Number.isInteger(direct)) {
    return String(direct);
  }
  const status = asRecord(record.projectStatus);
  const nested = status?.pullRequest;
  if (typeof nested === "string" && nested.trim().length > 0) {
    return nested.trim();
  }
  if (typeof nested === "number" && Number.isInteger(nested)) {
    return String(nested);
  }
  return null;
}

function rejectModelPullRequest(input: JsonObject | undefined): void {
  if (input !== undefined && Object.prototype.hasOwnProperty.call(input, "pullRequest")) {
    throw new Error("Sonar tools do not accept a model-supplied pullRequest. Query context is operator-bound.");
  }
}

function rejectModelCommit(input: JsonObject | undefined): void {
  if (input === undefined) {
    return;
  }
  for (const field of ["commit", "sha", "revision", "headSha", "head"]) {
    if (Object.prototype.hasOwnProperty.call(input, field)) {
      throw new Error("Sonar tools do not accept a model-supplied commit SHA.");
    }
  }
}

function readRequestedContext(result: Record<string, unknown>, toolName: string): SonarRequestedContext {
  const context = asRecord(result.requestedContext);
  if (!context) {
    throw new Error(`${toolName} is missing the operator-bound requested Sonar context.`);
  }
  if (context.scope === "main") {
    if (context.pullRequest !== null) {
      throw new Error(`${toolName} requested main context is inconsistent.`);
    }
    return { scope: "main", pullRequest: null };
  }
  if (context.scope === "pullRequest") {
    return { scope: "pullRequest", pullRequest: parsePullRequestKey(context.pullRequest) };
  }
  throw new Error(`${toolName} requested Sonar context is incomplete.`);
}

function readServerConfirmed(result: Record<string, unknown>, toolName: string): string | null {
  if (!Object.prototype.hasOwnProperty.call(result, "serverConfirmedPullRequest")) {
    throw new Error(`${toolName} is missing the server-confirmed pull-request field.`);
  }
  const value = result.serverConfirmedPullRequest;
  if (value === null) {
    return null;
  }
  return parsePullRequestKey(value);
}

export function assertConsistentSonarSnapshot(input: {
  readonly requestedPullRequest: string | null;
  readonly qualityGate: Record<string, unknown>;
  readonly issues: Record<string, unknown>;
}): void {
  const expected = requestedSonarContext({ pullRequest: input.requestedPullRequest });
  const gateRequested = readRequestedContext(input.qualityGate, "get_sonar_quality_gate");
  const issueRequested = readRequestedContext(input.issues, "search_sonar_issues");

  if (
    gateRequested.scope !== expected.scope ||
    issueRequested.scope !== expected.scope ||
    gateRequested.pullRequest !== expected.pullRequest ||
    issueRequested.pullRequest !== expected.pullRequest
  ) {
    throw new Error("Sonar quality-gate and issue snapshots do not share the operator-bound query context.");
  }

  if (input.qualityGate.projectKey !== PROJECT_KEY || input.issues.projectKey !== PROJECT_KEY) {
    throw new Error("Sonar snapshot project key does not match the NightWatch SRE project.");
  }
  if (input.qualityGate.apiStatus !== "success" || input.issues.apiStatus !== "success") {
    throw new Error("Sonar snapshot is incomplete because a required tool did not succeed.");
  }

  const gateConfirmed = readServerConfirmed(input.qualityGate, "get_sonar_quality_gate");
  const issueConfirmed = readServerConfirmed(input.issues, "search_sonar_issues");
  for (const confirmed of [gateConfirmed, issueConfirmed]) {
    if (confirmed === null) {
      continue;
    }
    if (expected.pullRequest === null) {
      throw new Error("Server-confirmed pull-request context was returned for a main-branch snapshot.");
    }
    if (confirmed !== expected.pullRequest) {
      throw new Error("Server-confirmed pull-request context does not match the operator-bound pull request.");
    }
  }
  if (gateConfirmed !== null && issueConfirmed !== null && gateConfirmed !== issueConfirmed) {
    throw new Error("Server-confirmed pull-request context differs between the quality gate and issue snapshot.");
  }
}

export async function collectUnresolvedIssueSnapshot(
  getPage: (page: number, pageSize: number) => Promise<SonarIssuePage>,
): Promise<{
  readonly total: number;
  readonly returnedCount: number;
  readonly issues: readonly SonarIssueRecord[];
}> {
  const issues: SonarIssueRecord[] = [];
  let expectedTotal: number | undefined;

  for (let page = 1; page <= MAX_ISSUE_PAGES; page += 1) {
    const data = await getPage(page, SONAR_ISSUE_PAGE_SIZE);
    const total = typeof data.total === "number" ? data.total : 0;
    if (expectedTotal === undefined) {
      expectedTotal = total;
    } else if (total !== expectedTotal) {
      throw new Error("Sonar unresolved issue total changed while collecting one live snapshot.");
    }

    const pageIssues = Array.isArray(data.issues) ? data.issues.map(mapIssue) : [];
    issues.push(...pageIssues);

    if (issues.length >= expectedTotal) {
      break;
    }
    if (pageIssues.length === 0) {
      break;
    }
  }

  const total = expectedTotal ?? 0;
  if (issues.length !== total) {
    throw new Error("Sonar unresolved issue snapshot is incomplete.");
  }

  return {
    total,
    returnedCount: issues.length,
    issues,
  };
}

const readOnlyAnnotations = {
  readOnly: true,
  destructive: false,
  idempotent: true,
  openWorld: true,
  risk: "low" as const,
  approval: {
    mode: "never" as const,
    reason: "This tool only reads SonarQube Cloud data.",
  },
};

export function createSonarTools(options?: { readonly pullRequest?: string }): ToolDefinition[] {
  const binding = bindSonarQueryContext(options?.pullRequest);
  const requestedContext = requestedSonarContext(binding);

  return [
    tool({
      name: "get_sonar_quality_gate",
      description:
        "Read the current SonarQube Cloud quality gate status for the NightWatch SRE project. Query context is bound by the operator and is not selected by the model.",
      inputSchema: jsonObjectSchema({}),
      annotations: {
        title: "Get SonarQube Quality Gate",
        ...readOnlyAnnotations,
      },
      async execute(input) {
        rejectModelPullRequest(input);
        rejectModelCommit(input);
        const data = await sonarGet(buildQualityGatePath(binding.pullRequest));

        return {
          tool: "get_sonar_quality_gate",
          projectKey: PROJECT_KEY,
          checkedAt: new Date().toISOString(),
          apiStatus: "success",
          requestedContext: {
            scope: requestedContext.scope,
            pullRequest: requestedContext.pullRequest,
          },
          serverConfirmedPullRequest: readServerConfirmedPullRequest(data),
          qualityGate: data.projectStatus?.status ?? "UNKNOWN",
          conditions: data.projectStatus?.conditions ?? [],
        };
      },
    }),

    tool({
      name: "search_sonar_issues",
      description:
        "Read every unresolved SonarQube Cloud issue for the NightWatch SRE project in one paginated snapshot. The optional limit is accepted for compatibility and does not truncate the snapshot. Query context is bound by the operator and is not selected by the model.",
      inputSchema: jsonObjectSchema(
        { limit: "integer" },
        { description: "Accepted for compatibility. The tool still returns every unresolved issue." },
      ),
      annotations: {
        title: "Search SonarQube Issues",
        ...readOnlyAnnotations,
      },
      async execute(input) {
        rejectModelPullRequest(input);
        rejectModelCommit(input);
        if (input.limit !== undefined) {
          const limit = Number(input.limit);
          if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
            throw new Error("limit must be an integer between 1 and 50.");
          }
        }

        let serverConfirmedPullRequest: string | null = null;
        const snapshot = await collectUnresolvedIssueSnapshot(async (page, pageSize) => {
          const data = await sonarGet(buildIssueSearchPath(page, pageSize, binding.pullRequest));
          const confirmed = readServerConfirmedPullRequest(data);
          if (confirmed !== null) {
            if (serverConfirmedPullRequest !== null && serverConfirmedPullRequest !== confirmed) {
              throw new Error("Server-confirmed pull-request context changed while collecting one live snapshot.");
            }
            serverConfirmedPullRequest = confirmed;
          }
          return data;
        });

        return {
          tool: "search_sonar_issues",
          projectKey: PROJECT_KEY,
          checkedAt: new Date().toISOString(),
          apiStatus: "success",
          requestedContext: {
            scope: requestedContext.scope,
            pullRequest: requestedContext.pullRequest,
          },
          serverConfirmedPullRequest,
          total: snapshot.total,
          returnedCount: snapshot.returnedCount,
          issues: snapshot.issues.map((issue) => ({
            key: issue.key as string,
            rule: issue.rule as string,
            severity: issue.severity as string,
            type: issue.type as string,
            message: issue.message as string,
            component: issue.component as string,
            line: typeof issue.line === "number" ? issue.line : null,
            status: issue.status as string,
          })),
        };
      },
    }),
  ];
}

export const sonarTools = createSonarTools();
