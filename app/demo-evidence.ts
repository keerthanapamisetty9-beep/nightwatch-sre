import type { EvidenceItem } from "./domain.js";
import { DEMO_TARGET_REPOSITORY, DEMO_TARGET_REVISIONS, DEMO_TARGET_VERSIONS } from "./demo-target.js";

const MINUTE = 60_000;

function at(base: number, offsetMinutes: number): string {
  return new Date(base + offsetMinutes * MINUTE).toISOString();
}

function series(base: number, startMinutes: number, values: readonly number[]): { at: string; value: number }[] {
  return values.map((value, index) => ({ at: at(base, startMinutes + index), value }));
}

/**
 * Supporting evidence for the demo checkout regression scenario. Every item is a labelled fixture:
 * isDemo is true, provenance is "demo-fixture", and each summary starts with "DEMO".
 */
export function checkoutScenarioEvidence(now: string): EvidenceItem[] {
  const base = Date.parse(now);
  const stamp = now.replace(/[^0-9]/g, "").slice(0, 14);
  const id = (suffix: string) => `DEMO-EVD-${stamp}-${suffix}`;
  const common = { environment: "demo", provenance: "demo-fixture" as const, isDemo: true };
  return [
    {
      ...common,
      id: id("deploy"),
      kind: "deployment",
      service: "checkout-api",
      observedAt: at(base, -12),
      summary: `DEMO deployment: checkout-api ${DEMO_TARGET_VERSIONS.baseline} -> ${DEMO_TARGET_VERSIONS.regression} rolled out to 4/4 replicas.`,
      data: {
        repository: DEMO_TARGET_REPOSITORY,
        version: DEMO_TARGET_VERSIONS.regression,
        revision: DEMO_TARGET_REVISIONS.regression,
        previousVersion: DEMO_TARGET_VERSIONS.baseline,
        previousRevision: DEMO_TARGET_REVISIONS.baseline,
        deployedBy: "demo-release-bot",
        strategy: "rolling",
        changeSummary: [
          "Simplify checkout route connection handling.",
          "Payment client makes a single attempt with an 8s timeout; retries moved to the provider.",
        ],
      },
    },
    {
      ...common,
      id: id("logs-checkout"),
      kind: "log",
      service: "checkout-api",
      observedAt: at(base, -1),
      summary: "DEMO logs: checkout-api payment timeouts followed by connection-pool acquire timeouts and HTTP 500s.",
      data: {
        lines: [
          { at: at(base, -10), level: "info", message: "checkout-api 1.42.0 started; DB_POOL_MAX=40" },
          { at: at(base, -8), level: "error", message: "payment charge failed: provider timeout after 8000ms orderId=ord_81723" },
          { at: at(base, -7), level: "error", message: "payment charge failed: provider timeout after 8000ms orderId=ord_81731" },
          { at: at(base, -5), level: "warn", message: "db pool: 38/40 connections in use, 0 idle" },
          { at: at(base, -4), level: "error", message: "db pool acquire timeout after 2000ms (40/40 in use, 112 waiting)" },
          { at: at(base, -3), level: "error", message: "POST /checkout 500 Internal Server Error: pool acquire timeout" },
          { at: at(base, -2), level: "error", message: "POST /checkout 500 Internal Server Error: pool acquire timeout" },
          { at: at(base, -1), level: "warn", message: "db pool: connections not returned after request failure (40 leased, 0 released in 60s)" },
        ],
      },
    },
    {
      ...common,
      id: id("logs-orders-db"),
      kind: "log",
      service: "orders-db",
      observedAt: at(base, 0),
      summary: "DEMO logs: orders-db sessions from checkout-api stuck idle in transaction.",
      data: {
        lines: [
          { at: at(base, -6), level: "warn", message: "160 of 200 connections used; 120 from checkout-api" },
          { at: at(base, -3), level: "warn", message: "118 sessions from checkout-api idle in transaction for > 120s" },
          { at: at(base, 0), level: "error", message: "remaining connection slots are reserved; rejecting new connection from checkout-api" },
        ],
      },
    },
    {
      ...common,
      id: id("metrics-checkout"),
      kind: "metric_series",
      service: "checkout-api",
      observedAt: at(base, 0),
      summary: "DEMO metrics: checkout-api 5xx ratio and p99 latency rose sharply after the 1.42.0 rollout.",
      data: {
        series: [
          { name: "http_5xx_ratio", unit: "%", points: series(base, -14, [0.2, 0.3, 0.2, 0.4, 1.1, 2.6, 3.9, 5.2, 6.4, 7.1, 7.6, 7.4, 7.8, 7.6, 7.7]) },
          { name: "http_request_duration_p99", unit: "s", points: series(base, -14, [0.41, 0.39, 0.42, 0.55, 0.9, 1.4, 1.9, 2.3, 2.6, 2.8, 2.84, 2.9, 2.86, 2.84, 2.88]) },
          { name: "db_pool_in_use", unit: "connections", points: series(base, -14, [9, 10, 9, 14, 21, 29, 35, 38, 40, 40, 40, 40, 40, 40, 40]) },
        ],
      },
    },
    {
      ...common,
      id: id("metrics-orders-db"),
      kind: "metric_series",
      service: "orders-db",
      observedAt: at(base, 0),
      summary: "DEMO metrics: orders-db active connections approached the pool limit.",
      data: {
        series: [
          { name: "db_connections_active", unit: "connections", points: series(base, -14, [52, 55, 54, 70, 96, 124, 150, 171, 186, 193, 196, 197, 196, 197, 196]) },
          { name: "db_pool_utilization", unit: "%", points: series(base, -14, [26, 28, 27, 35, 48, 62, 75, 86, 93, 97, 98, 98, 98, 98, 98]) },
        ],
      },
    },
  ];
}

/**
 * A separate deployment of the fixed demo revision (1.42.0 -> 1.42.1). It is never part of the default scenario:
 * adding it is the explicit way to point new investigations at 1.42.1, because the target resolver uses the most
 * recent deployment evidence. Existing evidence and investigation records keep referencing 1.42.0.
 */
export function fixedCheckoutDeploymentEvidence(now: string): EvidenceItem {
  const stamp = now.replace(/[^0-9]/g, "").slice(0, 14);
  return {
    id: `DEMO-EVD-${stamp}-deploy-fix`,
    kind: "deployment",
    service: "checkout-api",
    environment: "demo",
    observedAt: now,
    summary: `DEMO deployment: checkout-api ${DEMO_TARGET_VERSIONS.regression} -> ${DEMO_TARGET_VERSIONS.fixed} rolled out to 4/4 replicas.`,
    data: {
      repository: DEMO_TARGET_REPOSITORY,
      version: DEMO_TARGET_VERSIONS.fixed,
      revision: DEMO_TARGET_REVISIONS.fixed,
      previousVersion: DEMO_TARGET_VERSIONS.regression,
      previousRevision: DEMO_TARGET_REVISIONS.regression,
      deployedBy: "demo-release-bot",
      strategy: "rolling",
      changeSummary: [
        "Always release the checkout database connection (try/finally).",
        "Payment client unchanged: single attempt with an 8s timeout.",
      ],
    },
    provenance: "demo-fixture",
    isDemo: true,
  };
}

/**
 * A separate deployment of demo revision 1.42.2 (1.42.1 -> 1.42.2). Nothing records it automatically and no
 * workflow uses it yet; adding it is the explicit way to point new investigations at 1.42.2.
 */
export function decoupledCheckoutDeploymentEvidence(now: string): EvidenceItem {
  const stamp = now.replace(/[^0-9]/g, "").slice(0, 14);
  return {
    id: `DEMO-EVD-${stamp}-deploy-1-42-2`,
    kind: "deployment",
    service: "checkout-api",
    environment: "demo",
    observedAt: now,
    summary: `DEMO deployment: checkout-api ${DEMO_TARGET_VERSIONS.fixed} -> ${DEMO_TARGET_VERSIONS.decoupled} rolled out to 4/4 replicas.`,
    data: {
      repository: DEMO_TARGET_REPOSITORY,
      version: DEMO_TARGET_VERSIONS.decoupled,
      revision: DEMO_TARGET_REVISIONS.decoupled,
      previousVersion: DEMO_TARGET_VERSIONS.fixed,
      previousRevision: DEMO_TARGET_REVISIONS.fixed,
      deployedBy: "demo-release-bot",
      strategy: "rolling",
      changeSummary: [
        "Release the checkout database connection while waiting for the payment provider.",
        "Report payment errors and timeouts as an unknown outcome (order marked payment_unknown); never retry the charge.",
        "Payment client unchanged: single attempt with an 8s timeout.",
      ],
    },
    provenance: "demo-fixture",
    isDemo: true,
  };
}
