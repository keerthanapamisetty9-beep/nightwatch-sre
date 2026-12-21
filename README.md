# NightWatch SRE

**An overnight incident and code-quality watcher. Omega agents run the night shift, Tirion drafts the fixes,
SonarQube checks them, and a human approves anything that changes code.**

Built for the Night Shift hackathon: built with Tirion, runs on Omega.

- SonarQube Cloud project: [keerthanapamisetty9-beep_nightwatch-sre](https://sonarcloud.io/project/overview?id=keerthanapamisetty9-beep_nightwatch-sre)
- Unattended 6-hour run log: [`runs/autopilot/autopilot.jsonl`](runs/autopilot/autopilot.jsonl)
- Morning Report from that run: [`runs/reports/RPT-0001.md`](runs/reports/RPT-0001.md)

## The chore

Overnight alerts and new SonarQube findings pile up while nobody is watching. By morning someone has to work
out what fired, whether it matters, what changed, and what a safe fix would be. NightWatch does that work
overnight and leaves a short, honest Morning Report and reviewable patches. It never merges, deploys, or
remediates by itself.

## The crew

| Agent | Runs on | Job | Hands work to |
| --- | --- | --- | --- |
| **Monitor** (`quickstart.ts`) | Omega | Every 30 minutes: reads the SonarQube quality gate and unresolved issues through the `get_sonar_quality_gate` and `search_sonar_issues` tools, and records them as incidents | Investigator |
| **Incident investigator** (`app/agents/incident-investigator.ts`) | Omega | Investigates the oldest unresolved incident with read-only evidence tools: incident context, correlated incidents, deployments, logs, service metrics, and repository context | Tirion (plan-only code analysis) |
| **Tirion planner** (`tirion-worker.ts`) | `tirion --prompt`, plan mode | Reads the code at the verified revision and explains the likely cause; changes nothing | Investigator's report |
| **Sonar fixer** (`sonar-coding.ts`) | Omega | Picks one verified, open SonarQube issue on a pull request and hands it to Tirion with a fixed scope (one issue, the allowed files, the verified commit) | Tirion coding worker |
| **Tirion coding worker** (`tirion-coding-worker.ts`) | `tirion --prompt`, build mode | Edits a disposable clone inside a macOS Seatbelt sandbox (no network, no credentials, shell tool disabled, `fail-on-ask`) and returns an **unapplied** patch with its SHA-256 | Human approval |
| **Validator** (`patch-validation.ts`) | Omega | After human approval: applies the patch to a fresh clone, runs the required test suites in a sandbox, and re-checks SonarQube; never pushes or merges | Morning Report |
| **Autopilot** (`app/autopilot.ts`) | NightWatch server | Starts and resumes the 6-hour session, investigates one incident at a time, writes the run log and the Morning Report | Everyone |

How the work flows:

```
SonarQube / Alertmanager / Grafana
        │
   Omega Monitor ──► incident ──► Omega Investigator ──► Tirion (plan only) ──► report
        │
   Omega Sonar fixer ──► Tirion coding worker ──► unapplied patch + evidence
        │                                              │
        │                                   human approval (HMAC-signed)
        │                                              │
        └──────────── Morning Report ◄── Validator: tests + SonarQube re-check
```

Nothing is merged unless a human approves it and SonarQube passes it.

## Surviving a crash (pull the plug)

- Every store write is flushed, renamed into place, and backed up (`<store>.bak`). An unreadable store is
  rebuilt from the backup.
- Monitoring sessions record every cycle. After a restart the autopilot resumes the interrupted session.
  Completed cycles are never repeated, an interrupted cycle is retried once, and cycles missed while the
  process was down are marked skipped.
- An investigation cut off by a crash is recorded as interrupted, and the autopilot retries a failed
  investigation (at most 2 attempts in total).
- Every boot, recovery, heartbeat, cycle, investigation, report, and shutdown is appended to
  `runs/autopilot/autopilot.jsonl`, flushed and secret-redacted one line at a time.

Try it with `npx tsx scripts/pull-the-plug.ts`. It SIGKILLs the launchd-supervised server, then checks that
launchd restarted it and that the same session resumed by itself. `app/autopilot.test.ts` runs the same
check automatically.

## Quick start

Requirements: macOS (the sandbox uses Seatbelt), Node.js 22.18 or later, the
[Tirion CLI](https://github.com/tirioncode/tirion) with a configured provider, a SonarQube Cloud token,
and a Gemini API key.

```bash
npm install
cp .env.example .env          # then fill in SONAR_TOKEN, GEMINI_API_KEY, and the NightWatch flags you want
npm run typecheck
```

Run the night shift (web dashboard, unattended autopilot, and Morning Report):

```bash
NIGHTWATCH_AUTOPILOT=1 NIGHTWATCH_ENABLE_LIVE_MONITORING=1 NIGHTWATCH_ENABLE_INVESTIGATIONS=1 npm run app
# open http://127.0.0.1:4317
```

Other entry points:

| Command | What it does |
| --- | --- |
| `npm run monitor` | One Omega monitoring pass over SonarQube |
| `npm run investigate` | Omega picks an actionable SonarQube finding, and Tirion analyzes it (plan only) at the verified pull-request revision |
| `npm run code-patch -- --pull-request <n>` | Stage 1: the Omega Sonar fixer asks Tirion for a patch for one verified issue on that pull request |
| `npm run approve -- create-patch --actor <name> --coding-evidence <runs/...-sonar-coding-workflow.jsonl>` | Stage 2: a human reviews and signs approval for exactly that patch |
| `npm run validate-patch -- --coding-evidence <path> --approval-id <id> --check-sonar` | Stage 3: applies the approved patch to a disposable clone, validates it, and re-checks SonarQube |

Tests run offline with fake Tirion and fake SonarQube; they never call a model or the network:

```bash
npm run test:app && npm run test:approvals && npm run test:investigate && npm run test:coding
```

## Known limitations

- **Full Stage 3 validation needs a disposable macOS VM.** Several required suites start their own Seatbelt
  sandboxes and loopback servers, and macOS does not allow nested sandboxes. On the operator's own Mac these
  suites are reported as `blocked`, never as passed. The UTM-based isolated runner
  (`runner/`, [`docs/runners/utm-adapter.md`](docs/runners/utm-adapter.md)) is implemented and tested against
  fakes, but no VM template is provisioned yet.
- SonarQube findings are code-quality signals, not production outages, and the reports say so.
- Model-generated hypotheses are labelled as unconfirmed. Reports contain only recorded events.

## Install

```bash
npm install
```

## NightWatch SRE web app

A local dashboard for overnight incident response: incidents, services, AI investigations,
an activity timeline, monitoring sessions, and morning reports.

```bash
npm run app
# open http://127.0.0.1:4317
```

The server listens on `127.0.0.1` only. Data is stored in `data/nightwatch-store.json`
(git-ignored). Existing CLI investigation evidence in `runs/` is imported on startup; use
**AI Investigations → Re-scan run evidence** to pick up new runs.

### Try it with demo data

Use **Demo incident** or **Demo scenario** on the Overview or Incidents page, or the per-template
buttons in **Settings → Demo data**. Demo records are labelled DEMO DATA everywhere and are
counted separately in reports. Reset them from Settings by typing `RESET DEMO DATA`.

### Configuration

All configuration is read from the server environment or `.env`. The browser only ever sees
whether a credential is present, never its value.

| Variable | Purpose |
| --- | --- |
| `NIGHTWATCH_PORT` | Port (default `4317`). |
| `NIGHTWATCH_STORE_PATH` | Alternate store file. |
| `NIGHTWATCH_ENABLE_INVESTIGATIONS=1` | Allows Omega model-driven investigations (and the plan-only Tirion code analysis Omega may request) from the app. Off by default; without it, Investigate records rule-based correlation facts only. Does **not** enable live monitoring. |
| `NIGHTWATCH_ENABLE_LIVE_MONITORING=1` | Allows live monitoring sessions, whose cycles call SonarCloud and the model provider. Off by default. Independent of investigations. |
| `NIGHTWATCH_ENABLE_AGENT_RUNS` | Retired. It no longer enables anything; Settings flags it if it is still set. Use the two variables above. |
| `NIGHTWATCH_INGEST_TOKEN` | Required for alert ingestion. Every `POST /api/incidents/ingest` must send `Authorization: Bearer <token>`. Without a valid token (16+ non-whitespace characters), ingestion is disabled and all ingest requests get `403`. |
| `SONAR_TOKEN`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`, `TIRION_BIN` | Used by the existing monitor and Tirion worker. |

### Sending alerts

```bash
curl -X POST "http://127.0.0.1:4317/api/incidents/ingest?source=prometheus" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $NIGHTWATCH_INGEST_TOKEN" \
  -d '{"alerts":[{"status":"firing","labels":{"alertname":"HighLatency","service":"api","severity":"high"},"annotations":{"summary":"p99 above 2s"}}]}'
```

Sources: `prometheus` and `grafana` (Alertmanager-style `alerts[]`), `application`
(`service`, `message`, `level`, optional `errorType`, `count`, `stack`), and `sonarcloud`
(`issues[]`, recorded as code-quality findings, never as outages). Repeated alerts are folded into
the open incident with the same service, environment, category, and alert name. A `resolved`
alert closes the incident with a note that NightWatch performed no remediation.

#### Prometheus Alertmanager webhook configuration

Set `NIGHTWATCH_INGEST_TOKEN` (at least 16 non-whitespace characters) on the NightWatch server, then
configure an Alertmanager receiver in `alertmanager.yml`:

```yaml
receivers:
  - name: nightwatch-sre
    webhook_configs:
      - url: "http://127.0.0.1:4317/api/incidents/ingest?source=prometheus"
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials: "<NIGHTWATCH_INGEST_TOKEN>"
```

Each alert must include a service label (`service`, `app`, `job`, `namespace`, or `instance`) and
`alertname` (or `annotations.summary`).

#### Grafana alert webhook configuration

In Grafana **Alerting → Contact points → Add contact point**, choose **Webhook**:

- **URL:** `http://127.0.0.1:4317/api/incidents/ingest?source=grafana`
- **HTTP Method:** `POST`
- **Authorization Scheme:** `Bearer`
- **Authorization Credentials:** `<NIGHTWATCH_INGEST_TOKEN>`
- **Disable Resolve Message:** unchecked (so resolved alerts close open incidents)

Include a service label (`service`, `app`, `job`, `namespace`, or `instance`) on your alert rules.

#### Safe local connection test

To verify webhook ingestion without modifying your real `data/nightwatch-store.json`:

1. Start a temporary instance:
   `NIGHTWATCH_PORT=4318 NIGHTWATCH_STORE_PATH=/tmp/nw-test-store.json NIGHTWATCH_INGEST_TOKEN="local-test-token-1234" npm run app`
2. Send a synthetic Prometheus or Grafana webhook to `http://127.0.0.1:4318/api/incidents/ingest?source=prometheus`
   with `Authorization: Bearer local-test-token-1234` and confirm `202 Accepted`.
3. Open **Settings → Alert Sources & Webhook Readiness** to verify the source transitions from
   `Configured` to `Receiving Alerts` with the timestamp and `Accepted` result.
4. Stop the temporary server and delete `/tmp/nw-test-store.json`.

### App-triggered investigations

With `NIGHTWATCH_ENABLE_INVESTIGATIONS=1`, **Investigate** runs Omega with read-only evidence tools.
Only one agent investigation runs at a time. Bounds:

- each read-only data tool call: 30 seconds;
- the Tirion tool call: Tirion keeps its own 660-second plan bound (the tool allows 690 seconds for worktree setup and cleanup);
- the whole investigation: 15 minutes. At the deadline the investigation is recorded as failed with the reason, and the agent-run lock is released.

App-triggered artifacts (Omega evidence and traces, Tirion results, Tirion `latest-tirion-plan.jsonl`
and `tirion-plan-sessions.json`) are written under `runs/app-investigations/`, so they never replace
the CLI pointers in `runs/` and are not imported as CLI run evidence.

### Demo checkout-api repository

Demo investigations analyze a generated fixture repository, `demo://checkout-api` (`app/demo-target.ts`),
built in the system temp folder with fixed commit ids. It is demo data, not production code. Revisions are
only appended, so investigation records and deployment evidence that name earlier commits stay valid:

| Version | Commit | Contents |
| --- | --- | --- |
| 1.41.0 | `f51200ef9aba` | Baseline: `try/finally` releases the connection; payment client retries 3 times with a 2s timeout. |
| 1.42.0 | `e32cae34ae9b` | The demo incident's deployment. **Connection leak** (below). |
| 1.42.1 | `e1ddbc1f2290` | Connection release fixed, but the connection is **held during the payment call**. |
| 1.42.2 | `e6e3f153fe31` | Connection **released during the payment wait**; payment errors reported as an unknown outcome. |

- **1.42.0: connection leak (confirmed fixture defect).** `src/routes/checkout.ts` calls `connection.release()`
  only after the payment and both queries succeed. A payment timeout, a payment error, or a failed query skips the
  release, so each failure leaks one pool connection until checkout can no longer acquire one.
- **1.42.1: release fixed, connection still held during payment.** `pool.acquire()` stays outside `try`; every
  awaited step is inside it; `finally` calls `connection.release()` once. Each checkout still holds a database
  connection for up to the 8s payment timeout, so a slow provider can exhaust the pool without any leak.
- **1.42.2: no connection held during the payment wait.** The route reserves the order on one connection and
  releases it, calls the payment provider with no connection held, then records `paid` and the charge id on a
  fresh connection. Every connection is acquired and released (in `finally`) by one `withConnection` helper.
  - A payment error or timeout (including a synchronous client exception) raises `PaymentOutcomeUnknownError`
    and, best effort, marks the order `payment_unknown` (only if it is still `reserved`). It is never treated
    as a failed payment, and the charge is never retried.
  - A successful charge whose `paid` update or connection fails raises `PaymentNotRecordedError` carrying the
    charge id.
  - The payment client, its single attempt, and the 8s timeout are unchanged.

**Payment ambiguity and reconciliation (not solved by any revision).** Releasing connections does not make
payment outcomes reliable. In 1.42.2:

- *Outcome unknown after a timeout.* The provider may have charged the customer after the client gave up. The
  order is `payment_unknown`, or stays `reserved` if that update also failed.
- *Charge succeeded, persistence failed.* The charge id exists only in the `PaymentNotRecordedError`; if nothing
  logs it durably, it is lost. The order stays `reserved`.
- *Reserved orders need reconciliation.* There is no reconciliation job, no provider status lookup, and no
  outbox in the fixture: `payment_unknown` orders, stale `reserved` orders, and unrecorded charges must be
  resolved by an operator against the payment provider.
- *Idempotency and duplicate charges.* The payment client sends no idempotency key, so retrying an unresolved
  order can charge twice. The `reserved` update does not check the previous state, so two concurrent checkouts
  of the same order can both charge. The fixture has no driver API (such as affected-row counts) to detect either.

**Unexplained: idle-in-transaction evidence.** The demo orders-db logs report checkout-api sessions idle in
transaction, but no fixture revision opens a transaction and the fixture has no database driver.

`app/demo-fixture.test.ts` runs each revision's real route source against a fake pool and payment client
(deterministic promises, no timers or network), including a concurrency comparison of 1.42.1 and 1.42.2.

New demo scenarios still deploy 1.42.0. **Services & Monitoring → Demo Deployment** records the 1.42.0 → 1.42.1
deployment after confirmation. There is no workflow for 1.42.2: `decoupledCheckoutDeploymentEvidence`
(`app/demo-evidence.ts`) builds a 1.42.1 → 1.42.2 deployment record, but nothing records it. The target resolver
uses the most recent deployment evidence for a service; existing evidence is never rewritten.

### Monitoring sessions

**Services & Monitoring → Start 6-hour session** runs the existing SonarCloud monitor every 30
minutes (requires `NIGHTWATCH_ENABLE_LIVE_MONITORING=1`). Sessions persist in the store. A server restart
marks a running session *interrupted*; **Resume** continues it without repeating completed cycles,
retries an interrupted or failed cycle once, and marks cycles missed while stopped as skipped.
Each cycle is bounded (10 minutes by default); a cycle that exceeds it counts as a failed attempt.

### Unattended autopilot

`NIGHTWATCH_AUTOPILOT=1` removes the operator clicks from the overnight loop. It enables nothing on its own:
cycles still need `NIGHTWATCH_ENABLE_LIVE_MONITORING=1` and model-driven investigations still need
`NIGHTWATCH_ENABLE_INVESTIGATIONS=1`. With it, the server:

- starts a 6-hour session when none exists, and resumes an interrupted one after a restart (paused,
  stopped, and completed sessions are left alone);
- investigates the oldest unresolved live incident that has not been investigated, one at a time, and
  retries one whose investigation failed (at most 2 attempts); demo incidents only with
  `NIGHTWATCH_AUTOPILOT_INCLUDE_DEMO=1`;
- generates the Morning Report when the session completes and writes it to `runs/reports/<RPT>.md`;
- appends every boot, recovery, heartbeat (each 30 s tick), cycle, incident, investigation, report, and
  shutdown to `runs/autopilot/autopilot.jsonl`. Lines are secret-redacted and flushed to disk one by one.

The store is written with a flushed temp file and rename, keeping the previous version as
`<store>.bak`; an unreadable store is moved aside and rebuilt from the backup.

Supervision: `npx tsx scripts/render-launch-agent.ts` renders `ops/launchd/com.nightwatch.sre.plist`
(launchd `KeepAlive` under `caffeinate -ims`) and prints the `launchctl` commands; it installs nothing.
`npx tsx scripts/pull-the-plug.ts` SIGKILLs the supervised server and checks that launchd restarted it and
the same session resumed by itself. Limits: a real power cut also needs `sudo pmset autorestart 1` and
automatic login (unavailable with FileVault), and closing a MacBook lid still sleeps it.

The autopilot never approves, applies, pushes, or remediates anything; recommendations still require
human approval through the existing approval CLI.

### Safety

- Investigations are plan-only. NightWatch never applies fixes, deploys, merges, or remediates.
- Hypotheses are labelled as model-generated and unconfirmed; facts, recommendations, and
  unverified assumptions are kept separate.
- Alert ingestion (`POST /api/incidents/ingest`) accepts only the exact `NIGHTWATCH_INGEST_TOKEN`
  bearer token. A missing, wrong, or malformed `Authorization` header is rejected with `403` before
  the body is read, and nothing is recorded. The browser header is never accepted in its place.
- Other write requests (the web UI) require the `X-NightWatch-Client: web` header and a same-origin
  `Origin`; a bearer token does not authorize them.
- Reports contain only recorded events. Uptime and resolution times are not invented.

### Tests

```bash
npm run test:app          # web app, investigator, demo fixture, autopilot crash recovery
npm run test:approvals    # approval store, Seatbelt isolation, approval CLI
npm run test:investigate  # Omega + Tirion investigation pipeline
npm run test:coding       # Tirion coding worker, Sonar fixer, patch validation, isolated runner
```

## Omega scaffold reference

The sections below describe the files `omega init` generated for this project.

## Run

```bash
npm install
npm start
npm run typecheck
omega validate --spec omega.agent.json --json
omega workflow validate omega.workflow.json --json
```

`omega run` executes the spec against the declarations in `omega.capabilities.json`; `npm start`
runs the same agent through the SDK with the real implementations in `tools.ts`. Replace a stub in
`tools.ts` and delete its entry from `omega.capabilities.json` to move a capability from declared
to implemented.

Model id: `echo`.

## What Was Created

- `omega.agent.json`: portable agent spec for `nightwatch-sre`.
- `omega.capabilities.json`: declares the tools and skills the spec references, so `omega run` can execute this project. The tools are stubs; they return a receipt marked `stubbed` and never do real work.
- `omega.workflow.json`: executable workflow graph.
- `omega.blueprint.json`: visual Builder graph.
- `omega.eval.json`: first deterministic eval suite.
- `omega.simulation.json`: first operator rehearsal.
- `.omega/first-run.json`: generated first-run proof posture for the model credential and the sandbox.
- `.omega/first-run-evidence.json`: local evidence packet for credential availability and trace/eval/simulation/release receipt refs.
- `.omega/framework/nightwatch-sre/omega.framework.json`: portable framework bundle with release command plan.
- `quickstart.ts`: runnable local app entrypoint.
- `tools.ts`: generated tool stubs with evidence and approval annotations.
- `skills.ts`: generated skill manifests for every skill the spec declares.
- `scripts/check-scaffold.ts`: release guard that fails while generated tool stubs remain.

The scaffold is generated from the brief, so tools, skills, memory policy, approval flow, sandbox posture, tool contracts, and first proof cases are already shaped around the intended job.

## Release

Needed only before you deploy, not to try the agent. Check what is still missing:

```bash
omega first-run status --json
omega framework check .omega/framework/nightwatch-sre/omega.framework.json --json
omega framework commands .omega/framework/nightwatch-sre/omega.framework.json --script
```

After a workflow run, an eval and a simulation, record their ids. Replace `trace_id`, `eval_id`, `simulation_id` and `release_id` with yours; never pass a credential as an id:

```bash
omega first-run evidence --workflow-run trace_id --eval-result eval_id --simulation-result simulation_id --release release_id --json
```

`omega first-run status` lists each deploy check and what is still missing.

## First Run Posture

Score: 91%

- Model Credential: ready. Set the model secret before switching from the echo model to a hosted one.
- Sandbox Posture: ready. Review network, command allowlist, and secret refs before enabling external tools. A local sandbox's shell commands can read files outside the workspace: only macOS shell confinement denies the home directory's credential stores (~/.ssh, ~/.aws, ~/.gnupg, ~/.config/gcloud, ~/.kube, ~/.docker/config.json, ~/.netrc, ~/.git-credentials, ~/.config/gh, ~/.npmrc, ~/.pypirc, ~/.cargo/credentials, ~/.cargo/credentials.toml, ~/.azure, ~/.terraform.d, ~/.config/op, ~/Library/Keychains, ~/.omega, ~/.config/omega, ~/.codex/auth.json, ~/.claude/.credentials.json, ~/.config/anthropic, ~/.config/openai, ~/.vault-token, ~/.pgpass, ~/.config/configstore).
- Trace Path: ready. Run the workflow with streaming enabled and keep the emitted run id for review.
- Proof Gates: ready. Run eval, simulation, and workflow checks before release promotion.
- Release Packet: needs_review. Create a development release only after first-run evidence is captured and .omega/framework/nightwatch-sre/omega.framework.json passes.

## Lifecycle Workplan

- Create: ready. Spec and workflow validate without blocking first-run issues
- Connect: ready. Credentials, sandbox, and capability authority are reviewable
- Prove: ready. Proof receipts exist or carry reviewed disposition
- Operate: ready. Workflow/run trace receipt exists
- Learn: ready. Learning signals remain supervised or explicitly disabled
- Ship: needs_review. Development release record exists and production promotion remains gated

SonarQube Cloud analysis is enabled for this repository.
