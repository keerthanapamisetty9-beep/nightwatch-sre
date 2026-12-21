import assert from "node:assert/strict";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import ts from "typescript";
import { checkoutScenarioEvidence, decoupledCheckoutDeploymentEvidence, fixedCheckoutDeploymentEvidence } from "./demo-evidence.js";
import {
  DEMO_TARGET_FILES,
  DEMO_TARGET_REVISIONS,
  DEMO_TARGET_VERSIONS,
  demoGit,
  ensureDemoTargetRepo,
  type DemoTargetRevisionKey,
} from "./demo-target.js";
import { emptyStore, type Incident, type StoreData } from "./domain.js";
import { resolveInvestigationTarget } from "./targets.js";

/*
 * The generated checkout-api fixture has no test runner and no database driver, so it cannot run on its own.
 * This harness transpiles the fixture's real route source for a revision and runs it against a fake pool and
 * a fake payment client injected in place of its imports.
 */

const ROUTE = "src/routes/checkout.ts";

class FakeConnection {
  readonly queries: { sql: string; params: readonly unknown[] }[] = [];
  releases = 0;

  constructor(
    private readonly pool: FakePool,
    readonly id: number,
  ) {}

  async query(sql: string, params: readonly unknown[]): Promise<void> {
    this.queries.push({ sql, params });
    this.pool.log.push(`query#${this.id}:${/state = '(\w+)'/.exec(sql)?.[1] ?? "?"}`);
    const failure = this.pool.failQuery?.(sql);
    if (failure) throw failure;
  }

  release(): void {
    this.releases += 1;
    if (this.releases > 1) throw new Error(`connection ${this.id} released twice`);
    this.pool.released(this);
  }
}

/**
 * Without `queueWhenExhausted`, an exhausted pool fails the acquire at once. With it, acquires wait in FIFO
 * order for a released connection until `expireWaiters()` models the acquire timeout elapsing.
 */
class FakePool {
  inUse = 0;
  peakInUse = 0;
  acquireCalls = 0;
  readonly connections: FakeConnection[] = [];
  readonly log: string[] = [];
  failAcquire: Error | null = null;
  failAcquireOn: ((call: number) => Error | undefined) | null = null;
  failQuery: ((sql: string) => Error | undefined) | null = null;
  private readonly waiters: { resolve: () => void; reject: (error: Error) => void }[] = [];

  constructor(
    readonly max: number,
    readonly queueWhenExhausted = false,
  ) {}

  async acquire(): Promise<FakeConnection> {
    this.acquireCalls += 1;
    const failure = this.failAcquire ?? this.failAcquireOn?.(this.acquireCalls);
    if (failure) throw failure;
    if (this.inUse < this.max) {
      this.inUse += 1;
    } else if (!this.queueWhenExhausted) {
      throw new Error(`pool acquire timeout (${this.inUse}/${this.max} in use)`);
    } else {
      // A released connection is handed straight to the waiter, so inUse already counts it.
      await new Promise<void>((resolve, reject) => this.waiters.push({ resolve, reject }));
    }
    this.peakInUse = Math.max(this.peakInUse, this.inUse);
    const connection = new FakeConnection(this, this.connections.length + 1);
    this.connections.push(connection);
    this.log.push(`acquire#${connection.id}`);
    return connection;
  }

  released(connection: FakeConnection): void {
    this.log.push(`release#${connection.id}`);
    const next = this.waiters.shift();
    if (next) next.resolve();
    else this.inUse -= 1;
  }

  expireWaiters(): number {
    const expired = this.waiters.splice(0);
    for (const waiter of expired) waiter.reject(new Error(`pool acquire timeout after 2000ms (${this.inUse}/${this.max} in use)`));
    return expired.length;
  }
}

type Charge = (orderId: string, amountCents: number) => Promise<{ chargeId: string }>;
type Checkout = (req: { orderId: string; amountCents: number }) => Promise<{ status: number; chargeId: string }>;

interface RouteModule {
  readonly checkout: Checkout;
  readonly PaymentOutcomeUnknownError?: new (...args: never[]) => Error;
  readonly PaymentNotRecordedError?: new (...args: never[]) => Error;
}

function loadRoute(revision: DemoTargetRevisionKey, pool: FakePool, charge: Charge): RouteModule {
  const source = DEMO_TARGET_FILES[revision][ROUTE];
  assert.ok(source, `${revision} has no ${ROUTE}`);
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const modules: Record<string, unknown> = { "../db/pool": { pool }, "../payments/client": { charge } };
  const module = { exports: {} as Partial<RouteModule> };
  const requireFake = (name: string) => {
    if (!(name in modules)) throw new Error(`fixture route imports an unexpected module: ${name}`);
    return modules[name];
  };
  new Function("module", "exports", "require", outputText)(module, module.exports, requireFake);
  assert.equal(typeof module.exports.checkout, "function");
  return module.exports as RouteModule;
}

function loadCheckout(revision: DemoTargetRevisionKey, pool: FakePool, charge: Charge): Checkout {
  return loadRoute(revision, pool, charge).checkout;
}

const REQUEST = { orderId: "ord_1", amountCents: 1299 };
const paid: Charge = async (orderId) => ({ chargeId: `ch_${orderId}` });
const paymentTimeout = () => new Error("payment charge failed: provider timeout after 8000ms");

function assertEveryConnectionReleasedOnce(pool: FakePool): void {
  for (const connection of pool.connections) assert.equal(connection.releases, 1, `connection ${connection.id} releases`);
  assert.equal(pool.inUse, 0);
}

/* ---------- 1.42.1 behaviour ---------- */

test("1.42.1: a successful checkout runs both queries in order and releases the connection once", async () => {
  const pool = new FakePool(4);
  const checkout = loadCheckout("fixed", pool, paid);
  assert.deepEqual(await checkout(REQUEST), { status: 200, chargeId: "ch_ord_1" });
  assert.equal(pool.connections.length, 1);
  assert.deepEqual(
    pool.connections[0]!.queries.map((query) => query.params),
    [["ord_1"], ["ord_1", "ch_ord_1"]],
  );
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.1: a payment timeout propagates unchanged, skips the second query, and releases the connection", async () => {
  const pool = new FakePool(4);
  const timeout = paymentTimeout();
  const checkout = loadCheckout("fixed", pool, async () => {
    throw timeout;
  });
  await assert.rejects(checkout(REQUEST), (error) => error === timeout);
  assert.equal(pool.connections[0]!.queries.length, 1);
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.1: a synchronous exception from the payment client releases the connection", async () => {
  const pool = new FakePool(4);
  const boom = new Error("payment client threw synchronously");
  const checkout = loadCheckout("fixed", pool, (() => {
    throw boom;
  }) as unknown as Charge);
  await assert.rejects(checkout(REQUEST), (error) => error === boom);
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.1: a failed first query skips the payment and releases the connection", async () => {
  const pool = new FakePool(4);
  const failure = new Error("orders-db: reserve failed");
  pool.failQuery = (sql) => (sql.includes("'reserved'") ? failure : undefined);
  let charged = 0;
  const checkout = loadCheckout("fixed", pool, async (orderId) => {
    charged += 1;
    return { chargeId: `ch_${orderId}` };
  });
  await assert.rejects(checkout(REQUEST), (error) => error === failure);
  assert.equal(charged, 0);
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.1: a failed second query after a successful charge releases the connection (the charge stays unrecorded)", async () => {
  const pool = new FakePool(4);
  const failure = new Error("orders-db: mark paid failed");
  pool.failQuery = (sql) => (sql.includes("'paid'") ? failure : undefined);
  let charged = 0;
  const checkout = loadCheckout("fixed", pool, async (orderId) => {
    charged += 1;
    return { chargeId: `ch_${orderId}` };
  });
  await assert.rejects(checkout(REQUEST), (error) => error === failure);
  assert.equal(charged, 1, "the provider was charged; 1.42.1 does not reconcile this");
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.1: a failed pool acquisition propagates and never releases or charges", async () => {
  const pool = new FakePool(4);
  pool.failAcquire = new Error("pool acquire timeout after 2000ms");
  let charged = 0;
  const checkout = loadCheckout("fixed", pool, async (orderId) => {
    charged += 1;
    return { chargeId: `ch_${orderId}` };
  });
  await assert.rejects(checkout(REQUEST), (error) => error === pool.failAcquire);
  assert.equal(pool.connections.length, 0);
  assert.equal(charged, 0);
  assert.equal(pool.inUse, 0);
});

/* ---------- Regression: 1.42.0 vs 1.42.1 ---------- */

async function exhaustPool(revision: DemoTargetRevisionKey) {
  const pool = new FakePool(2);
  const failing = loadCheckout(revision, pool, async () => {
    throw paymentTimeout();
  });
  const errors: string[] = [];
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await failing({ orderId: `ord_${attempt}`, amountCents: 100 }).catch((error: Error) => errors.push(error.message));
  }
  const next = await loadCheckout(revision, pool, paid)({ orderId: "ord_next", amountCents: 100 }).then(
    (result) => ({ ok: true as const, result }),
    (error: Error) => ({ ok: false as const, error: error.message }),
  );
  return { pool, errors, next };
}

test("pool exhaustion: 1.42.0 leaks a connection per payment timeout until checkout fails to acquire", async () => {
  const { pool, errors, next } = await exhaustPool("regression");
  assert.equal(pool.inUse, 2, "1.42.0 never returned the connections");
  assert.deepEqual(pool.connections.map((connection) => connection.releases), [0, 0]);
  assert.equal(errors.filter((message) => /provider timeout/.test(message)).length, 2);
  assert.equal(errors.filter((message) => /pool acquire timeout/.test(message)).length, 3);
  assert.equal(next.ok, false);
});

test("pool exhaustion: 1.42.1 returns every connection, so checkout still works after repeated payment timeouts", async () => {
  const { pool, errors, next } = await exhaustPool("fixed");
  assert.equal(errors.length, 5);
  assert.ok(errors.every((message) => /provider timeout/.test(message)), "only payment errors, never pool errors");
  assert.deepEqual(next, { ok: true, result: { status: 200, chargeId: "ch_ord_next" } });
  assertEveryConnectionReleasedOnce(pool);
  assert.equal(pool.connections.length, 6);
});

/* ---------- Fixture content and lifecycle ---------- */

test("1.42.1 changes only the route's connection handling and release metadata; payment behaviour is unchanged", () => {
  const regression = DEMO_TARGET_FILES.regression;
  const fixed = DEMO_TARGET_FILES.fixed;
  assert.deepEqual(Object.keys(fixed).sort(), Object.keys(regression).sort());
  const changed = Object.keys(fixed).filter((file) => fixed[file] !== regression[file]).sort();
  assert.deepEqual(changed, ["CHANGELOG.md", "deploy/checkout-api.yaml", "package.json", ROUTE]);
  assert.equal(fixed["src/payments/client.ts"], regression["src/payments/client.ts"]);
  assert.equal(fixed["src/db/pool.ts"], regression["src/db/pool.ts"]);
  assert.equal(
    fixed["deploy/checkout-api.yaml"]!.replace("version: 1.42.1", "version: 1.42.0"),
    regression["deploy/checkout-api.yaml"],
    "only the version changes in the deployment config",
  );
  const route = fixed[ROUTE]!;
  assert.ok(route.indexOf("await pool.acquire()") < route.indexOf("try {"), "acquire stays outside try");
  assert.equal(route.match(/connection\.release\(\)/g)?.length, 1);
  assert.match(route, /finally \{\s*connection\.release\(\);\s*\}/);
});

test("the demo repository appends 1.42.1 and 1.42.2 without changing the historical 1.41.0, 1.42.0, and 1.42.1 commits", async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), "nightwatch-demo-fixture-test-")));
  try {
    const repo = await ensureDemoTargetRepo(root);
    assert.equal(repo.baseline, "f51200ef9aba41f751c79106111d546b8fceadba");
    assert.equal(repo.regression, "e32cae34ae9b5620e87a48969bc991f4d16a05ba");
    assert.equal(repo.fixed, "e1ddbc1f2290ea203dcd8f4f895d6147c37df46f");
    assert.equal(repo.decoupled, DEMO_TARGET_REVISIONS.decoupled);
    assert.equal(new Set([repo.baseline, repo.regression, repo.fixed, repo.decoupled]).size, 4);
    const chain = [repo.baseline, repo.regression, repo.fixed, repo.decoupled];
    const history = (await demoGit(repo.path, ["rev-list", "--reverse", "HEAD"])).split("\n").filter(Boolean);
    assert.deepEqual(history, chain);

    for (const key of ["baseline", "regression", "fixed", "decoupled"] as const) {
      const files = (await demoGit(repo.path, ["ls-tree", "-r", "--name-only", DEMO_TARGET_REVISIONS[key]])).split("\n").filter(Boolean);
      assert.deepEqual(files.sort(), Object.keys(DEMO_TARGET_FILES[key]).sort(), key);
      for (const file of files) {
        assert.equal(await demoGit(repo.path, ["show", `${DEMO_TARGET_REVISIONS[key]}:${file}`]), DEMO_TARGET_FILES[key][file], `${key}:${file}`);
      }
    }
    assert.doesNotMatch(await demoGit(repo.path, ["show", `${repo.regression}:${ROUTE}`]), /finally/, "1.42.0 still contains the defect");
    assert.doesNotMatch(await demoGit(repo.path, ["show", `${repo.fixed}:${ROUTE}`]), /withConnection/, "1.42.1 still holds the connection during payment");

    // Repositories built by earlier NightWatch versions (two or three commits) are rebuilt with the same ids.
    for (const olderHead of [repo.regression, repo.fixed]) {
      await demoGit(repo.path, ["reset", "--quiet", "--hard", olderHead]);
      const rebuilt = await ensureDemoTargetRepo(root);
      assert.deepEqual((await demoGit(rebuilt.path, ["rev-list", "--reverse", "HEAD"])).split("\n").filter(Boolean), chain, olderHead);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("existing deployment evidence still resolves to 1.42.0; only an added 1.42.1 deployment selects the fix", async () => {
  const now = "2026-12-18T03:00:00.000Z";
  const scenario = checkoutScenarioEvidence(now);
  const incident: Incident = {
    id: "INC-TEST",
    service: "checkout-api",
    isDemo: true,
  } as Incident;
  const data = (evidence: StoreData["evidence"]): StoreData => ({ ...emptyStore(), evidence });
  const deps = { ensureDemoRepo: async () => ({ path: "/nonexistent-demo-repo", ...DEMO_TARGET_REVISIONS }) };

  const historical = await resolveInvestigationTarget(data(scenario), incident, "checkout-api", deps);
  assert.ok(historical.ok);
  assert.equal(historical.target.revision, DEMO_TARGET_REVISIONS.regression);
  assert.equal(historical.target.previousRevision, DEMO_TARGET_REVISIONS.baseline);

  const fix = fixedCheckoutDeploymentEvidence("2026-12-19T09:30:00.000Z");
  assert.equal((fix.data as { version: string }).version, DEMO_TARGET_VERSIONS.fixed);
  const selected = await resolveInvestigationTarget(data([...scenario, fix]), incident, "checkout-api", deps);
  assert.ok(selected.ok);
  assert.equal(selected.target.revision, DEMO_TARGET_REVISIONS.fixed);
  assert.equal(selected.target.previousRevision, DEMO_TARGET_REVISIONS.regression);
  assert.equal(selected.target.deploymentEvidenceId, fix.id);
  assert.deepEqual(checkoutScenarioEvidence(now), scenario, "the default scenario is unchanged");
  assert.ok(!scenario.some((item) => item.id === fix.id));
});

/* ---------- 1.42.2: no connection held during the payment call ---------- */

interface Deferred<T> {
  readonly promise: Promise<T>;
  resolve(value: T): void;
  reject(error: unknown): void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((onResolve, onReject) => {
    resolve = onResolve;
    reject = onReject;
  });
  return { promise, resolve, reject };
}

/** Runs every pending promise callback; no wall-clock time passes. */
const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

/** A payment provider whose calls stay pending until the test resolves them. */
function slowProvider(pool: FakePool) {
  const pending = new Map<string, Deferred<{ chargeId: string }>>();
  const charge: Charge = (orderId) => {
    pool.log.push("charge:start");
    const call = deferred<{ chargeId: string }>();
    pending.set(orderId, call);
    return call.promise.finally(() => pool.log.push("charge:end"));
  };
  return {
    charge,
    pending,
    pay(orderId: string) {
      pending.get(orderId)!.resolve({ chargeId: `ch_${orderId}` });
    },
  };
}

function trackedCharge(pool: FakePool, outcome: (orderId: string) => Promise<{ chargeId: string }>) {
  const calls: string[] = [];
  const charge: Charge = (orderId) => {
    calls.push(orderId);
    pool.log.push("charge:start");
    return outcome(orderId);
  };
  return { charge, calls };
}

const sqlStates = (pool: FakePool) => pool.connections.flatMap((connection) => connection.queries.map((query) => /state = '(\w+)'/.exec(query.sql)?.[1]));

test("1.42.2: a successful checkout reserves, releases, pays with no connection held, then records on a fresh connection", async () => {
  const pool = new FakePool(4);
  const checkout = loadCheckout("decoupled", pool, async (orderId) => {
    pool.log.push("charge:start");
    pool.log.push(`charge:inUse=${pool.inUse}`);
    return { chargeId: `ch_${orderId}` };
  });
  assert.deepEqual(await checkout(REQUEST), { status: 200, chargeId: "ch_ord_1" });
  assert.deepEqual(pool.log, ["acquire#1", "query#1:reserved", "release#1", "charge:start", "charge:inUse=0", "acquire#2", "query#2:paid", "release#2"]);
  assert.deepEqual(
    pool.connections.map((connection) => connection.queries.map((query) => query.params)),
    [[["ord_1"]], [["ord_1", "ch_ord_1"]]],
  );
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.2: while the payment call is pending no connection is held; the second connection is acquired only after it succeeds", async () => {
  const pool = new FakePool(4);
  const provider = slowProvider(pool);
  const result = loadCheckout("decoupled", pool, provider.charge)(REQUEST);
  await settle();
  assert.equal(provider.pending.size, 1, "the payment call has started");
  assert.equal(pool.inUse, 0, "no connection is held during the payment wait");
  assert.deepEqual(pool.log, ["acquire#1", "query#1:reserved", "release#1", "charge:start"]);

  provider.pay(REQUEST.orderId);
  assert.deepEqual(await result, { status: 200, chargeId: "ch_ord_1" });
  assert.ok(pool.log.indexOf("acquire#2") > pool.log.indexOf("charge:end"));
  assertEveryConnectionReleasedOnce(pool);
});

for (const variant of [
  { name: "a payment timeout", make: (error: Error): Charge => async () => { throw error; } },
  { name: "a synchronous payment-client exception", make: (error: Error): Charge => (() => { throw error; }) as unknown as Charge },
]) {
  test(`1.42.2: ${variant.name} is an unknown payment outcome, never a failure; the order is marked payment_unknown`, async () => {
    const pool = new FakePool(4);
    const cause = paymentTimeout();
    const route = loadRoute("decoupled", pool, variant.make(cause));
    await assert.rejects(route.checkout(REQUEST), (error: Error & { cause?: unknown; orderId?: string }) => {
      assert.ok(error instanceof route.PaymentOutcomeUnknownError!);
      assert.equal(error.name, "PaymentOutcomeUnknownError");
      assert.equal(error.cause, cause);
      assert.equal(error.orderId, "ord_1");
      assert.match(error.message, /payment outcome unknown .* reconcile with the payment provider before any retry/);
      return true;
    });
    assert.deepEqual(sqlStates(pool), ["reserved", "payment_unknown"]);
    assert.match(pool.connections[1]!.queries[0]!.sql, /SET state = 'payment_unknown' WHERE id = \$1 AND state = 'reserved'/);
    assertEveryConnectionReleasedOnce(pool);
  });
}

test("1.42.2: the payment is attempted once; nothing retries after an unknown outcome", async () => {
  const pool = new FakePool(4);
  const provider = trackedCharge(pool, async () => { throw paymentTimeout(); });
  await assert.rejects(loadCheckout("decoupled", pool, provider.charge)(REQUEST), /payment outcome unknown/);
  assert.deepEqual(provider.calls, ["ord_1"]);
});

test("1.42.2: if marking payment_unknown fails, the unknown outcome is still reported and every connection is released", async () => {
  for (const setup of [
    (pool: FakePool) => { pool.failQuery = (sql) => (sql.includes("'payment_unknown'") ? new Error("orders-db: update failed") : undefined); },
    (pool: FakePool) => { pool.failAcquireOn = (call) => (call === 2 ? new Error("pool acquire timeout after 2000ms") : undefined); },
  ]) {
    const pool = new FakePool(4);
    setup(pool);
    const cause = paymentTimeout();
    const route = loadRoute("decoupled", pool, async () => { throw cause; });
    await assert.rejects(route.checkout(REQUEST), (error: Error & { cause?: unknown }) => error instanceof route.PaymentOutcomeUnknownError! && error.cause === cause);
    assertEveryConnectionReleasedOnce(pool);
  }
});

test("1.42.2: a failed first query propagates unchanged and the payment is never attempted", async () => {
  const pool = new FakePool(4);
  const failure = new Error("orders-db: reserve failed");
  pool.failQuery = (sql) => (sql.includes("'reserved'") ? failure : undefined);
  const provider = trackedCharge(pool, async (orderId) => ({ chargeId: `ch_${orderId}` }));
  await assert.rejects(loadCheckout("decoupled", pool, provider.charge)(REQUEST), (error) => error === failure);
  assert.deepEqual(provider.calls, []);
  assert.equal(pool.connections.length, 1);
  assertEveryConnectionReleasedOnce(pool);
});

test("1.42.2: a failed first acquisition propagates unchanged; nothing is charged or released", async () => {
  const pool = new FakePool(4);
  const failure = new Error("pool acquire timeout after 2000ms");
  pool.failAcquireOn = (call) => (call === 1 ? failure : undefined);
  const provider = trackedCharge(pool, async (orderId) => ({ chargeId: `ch_${orderId}` }));
  await assert.rejects(loadCheckout("decoupled", pool, provider.charge)(REQUEST), (error) => error === failure);
  assert.deepEqual(provider.calls, []);
  assert.equal(pool.connections.length, 0);
  assert.equal(pool.inUse, 0);
});

for (const variant of [
  { name: "the 'paid' update fails", setup: (pool: FakePool, failure: Error) => { pool.failQuery = (sql) => (sql.includes("'paid'") ? failure : undefined); }, connections: 2 },
  { name: "the second connection cannot be acquired", setup: (pool: FakePool, failure: Error) => { pool.failAcquireOn = (call) => (call === 2 ? failure : undefined); }, connections: 1 },
]) {
  test(`1.42.2: when ${variant.name} after a successful charge, the charge id is reported, not lost or retried`, async () => {
    const pool = new FakePool(4);
    const failure = new Error("orders-db unavailable");
    variant.setup(pool, failure);
    const provider = trackedCharge(pool, async (orderId) => ({ chargeId: `ch_${orderId}` }));
    const route = loadRoute("decoupled", pool, provider.charge);
    await assert.rejects(route.checkout(REQUEST), (error: Error & { cause?: unknown; chargeId?: string; orderId?: string }) => {
      assert.ok(error instanceof route.PaymentNotRecordedError!);
      assert.equal(error.name, "PaymentNotRecordedError");
      assert.equal(error.chargeId, "ch_ord_1");
      assert.equal(error.orderId, "ord_1");
      assert.equal(error.cause, failure);
      assert.match(error.message, /was charged \(ch_ord_1\) but the payment was not recorded/);
      return true;
    });
    assert.deepEqual(provider.calls, ["ord_1"]);
    assert.equal(pool.connections.length, variant.connections);
    assert.ok(!sqlStates(pool).includes("payment_unknown"), "a known charge is not reported as unknown");
    assertEveryConnectionReleasedOnce(pool);
  });
}

/* ---------- Concurrency: slow payments against a small pool ---------- */

/**
 * Six concurrent checkouts against a 2-connection pool whose payment calls all stay pending. After the
 * waiting acquires time out (expireWaiters), every pending payment succeeds.
 */
async function slowPaymentsUnderLoad(revision: DemoTargetRevisionKey) {
  const pool = new FakePool(2, true);
  const provider = slowProvider(pool);
  const checkout = loadCheckout(revision, pool, provider.charge);
  const orders = Array.from({ length: 6 }, (_, index) => `ord_${index}`);
  const results = orders.map((orderId) => checkout({ orderId, amountCents: 100 }));
  await settle();
  const paymentsWaiting = provider.pending.size;
  const heldDuringWait = pool.inUse;
  const timedOut = pool.expireWaiters();
  for (const orderId of provider.pending.keys()) provider.pay(orderId);
  const settled = await Promise.allSettled(results);
  return {
    pool,
    paymentsWaiting,
    heldDuringWait,
    timedOut,
    succeeded: settled.filter((entry) => entry.status === "fulfilled").length,
    errors: settled.flatMap((entry) => (entry.status === "rejected" ? [(entry.reason as Error).message] : [])),
  };
}

test("concurrency: 1.42.1 holds the whole pool during slow payments, so other checkouts time out waiting", async () => {
  const run = await slowPaymentsUnderLoad("fixed");
  assert.equal(run.paymentsWaiting, 2, "only as many payments as pool connections can be in flight");
  assert.equal(run.heldDuringWait, 2, "every connection is held during the payment wait");
  assert.equal(run.timedOut, 4);
  assert.equal(run.succeeded, 2);
  assert.equal(run.errors.length, 4);
  assert.ok(run.errors.every((message) => /pool acquire timeout/.test(message)));
  assertEveryConnectionReleasedOnce(run.pool);
});

test("concurrency: 1.42.2 runs all slow payments at once with no connection held during the wait", async () => {
  const run = await slowPaymentsUnderLoad("decoupled");
  assert.equal(run.paymentsWaiting, 6, "every checkout reached the payment call");
  assert.equal(run.heldDuringWait, 0, "no connection is held during the payment wait");
  assert.equal(run.timedOut, 0);
  assert.equal(run.succeeded, 6);
  assert.deepEqual(run.errors, []);
  assert.ok(run.pool.peakInUse <= 2, "the pool limit is respected");
  assert.equal(run.pool.connections.length, 12, "one reserve and one record connection per checkout");
  assertEveryConnectionReleasedOnce(run.pool);
});

test("pool exhaustion after repeated payment timeouts: 1.42.2 keeps working like 1.42.1, unlike 1.42.0", async () => {
  const { pool, errors, next } = await exhaustPool("decoupled");
  assert.equal(errors.length, 5);
  assert.ok(errors.every((message) => /payment outcome unknown/.test(message)), "only unknown-outcome errors, never pool errors");
  assert.deepEqual(next, { ok: true, result: { status: 200, chargeId: "ch_ord_next" } });
  assertEveryConnectionReleasedOnce(pool);
});

/* ---------- 1.42.2 fixture content and evidence ---------- */

test("1.42.2 changes only the route and release metadata; the payment client, pool, and timeouts are unchanged", () => {
  const previous = DEMO_TARGET_FILES.fixed;
  const next = DEMO_TARGET_FILES.decoupled;
  assert.deepEqual(Object.keys(next).sort(), Object.keys(previous).sort());
  const changed = Object.keys(next).filter((file) => next[file] !== previous[file]).sort();
  assert.deepEqual(changed, ["CHANGELOG.md", "deploy/checkout-api.yaml", "package.json", ROUTE]);
  assert.equal(next["src/payments/client.ts"], DEMO_TARGET_FILES.regression["src/payments/client.ts"]);
  assert.equal(next["src/db/pool.ts"], previous["src/db/pool.ts"]);
  assert.equal(next["deploy/checkout-api.yaml"]!.replace("version: 1.42.2", "version: 1.42.1"), previous["deploy/checkout-api.yaml"]);
  const route = next[ROUTE]!;
  assert.equal(route.match(/pool\.acquire\(\)/g)?.length, 1, "every acquire goes through withConnection");
  assert.equal(route.match(/connection\.release\(\)/g)?.length, 1);
  assert.match(route, /const connection = await pool\.acquire\(\);\s*try \{\s*return await work\(connection\);\s*\} finally \{\s*connection\.release\(\);\s*\}/);
  assert.equal(route.match(/\bcharge\(/g)?.length, 1, "a single payment attempt");
  const changelog = next["CHANGELOG.md"]!;
  assert.ok(changelog.endsWith(previous["CHANGELOG.md"]!.replace(/^# Changelog[^\n]*\n\n/, "")), "earlier changelog entries are kept verbatim");
  assert.match(changelog, /no reconciliation job/);
  assert.match(changelog, /no idempotency key/);
});

test("evidence: existing deployments keep resolving to 1.42.0 and 1.42.1; only an added 1.42.2 deployment selects 1.42.2", async () => {
  const scenario = checkoutScenarioEvidence("2026-12-18T03:00:00.000Z");
  const incident = { id: "INC-TEST", service: "checkout-api", isDemo: true } as Incident;
  const data = (evidence: StoreData["evidence"]): StoreData => ({ ...emptyStore(), evidence });
  const deps = { ensureDemoRepo: async () => ({ path: "/nonexistent-demo-repo", ...DEMO_TARGET_REVISIONS }) };
  const fix = fixedCheckoutDeploymentEvidence("2026-12-19T13:12:03.000Z");
  const next = decoupledCheckoutDeploymentEvidence("2026-12-19T15:30:00.000Z");

  const resolveWith = async (evidence: StoreData["evidence"]) => {
    const resolved = await resolveInvestigationTarget(data(evidence), incident, "checkout-api", deps);
    assert.ok(resolved.ok);
    return resolved.target;
  };
  assert.equal((await resolveWith(scenario)).revision, DEMO_TARGET_REVISIONS.regression);
  assert.equal((await resolveWith([...scenario, fix])).revision, DEMO_TARGET_REVISIONS.fixed);
  const selected = await resolveWith([...scenario, fix, next]);
  assert.equal(selected.revision, "e6e3f153fe31471d0fac899081f08e383a314de3");
  assert.equal(selected.previousRevision, DEMO_TARGET_REVISIONS.fixed);
  assert.equal(selected.deploymentEvidenceId, next.id);
  assert.equal(next.id, "DEMO-EVD-20261219153000-deploy-1-42-2");
  assert.equal((next.data as { version: string }).version, "1.42.2");
  assert.deepEqual(fixedCheckoutDeploymentEvidence("2026-12-19T13:12:03.000Z"), fix, "the 1.42.1 builder is unchanged");
  assert.ok(!scenario.some((item) => item.id === next.id), "the default scenario never includes 1.42.2");
});
