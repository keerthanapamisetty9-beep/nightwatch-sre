import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { after, before, describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import { JSDOM } from "jsdom";

/* Regression tests for DOM XSS in the web UI: API data and the URL must only ever become text or attribute values. */

interface SafeHtmlModule {
  html(strings: TemplateStringsArray, ...values: unknown[]): unknown;
  flag(name: string, on: boolean): unknown;
  mount(target: Element, content: unknown): void;
  isSafeUrl(value: string): boolean;
}
interface IconsModule {
  iconNode(name: string, size?: number, doc?: Document): Element;
}

const loadSafeHtml = async () => (await import(pathToFileURL(resolve("web/safe-html.js")).href)) as SafeHtmlModule;
const loadIcons = async () => (await import(pathToFileURL(resolve("web/icons.js")).href)) as IconsModule;

const SCRIPT = "<script>window.__pwned = 1</script>";
const IMG = '<img src=x onerror="window.__pwned = 1">';
const QUOTES = `" autofocus onfocus="window.__pwned = 1" nwinjected="' onmouseover='window.__pwned = 1`;
const EVIL = `${SCRIPT}${IMG}${QUOTES}`;
const ACTIVE_ELEMENTS = "script, img, iframe, object, embed, link, meta, style, base, form, foreignObject";

/** Fails if `root` contains anything a payload could have created: active elements, handler attributes, or odd URLs. */
function assertInert(root: Element) {
  assert.equal(root.querySelectorAll(ACTIVE_ELEMENTS).length, 0, "no injected elements");
  for (const element of root.querySelectorAll("*")) {
    for (const attribute of element.attributes) {
      assert.ok(!attribute.name.toLowerCase().startsWith("on"), `no event handler attribute (${attribute.name})`);
      assert.ok(!["autofocus", "nwinjected"].includes(attribute.name), `no injected attribute (${attribute.name})`);
    }
    const href = element.getAttribute("href");
    if (href !== null) assert.match(href, /^(#|\/(?!\/))/, `href stays in the app (${href})`);
  }
}

describe("safe-html renderer", () => {
  let dom: JSDOM;
  let doc: Document;
  let ui: SafeHtmlModule;
  const render = (content: unknown) => {
    const host = doc.createElement("div");
    ui.mount(host, content);
    return host;
  };

  before(async () => {
    dom = new JSDOM("<!doctype html><body></body>", { runScripts: "outside-only" });
    doc = dom.window.document;
    ui = await loadSafeHtml();
  });
  after(() => dom.window.close());

  test("<script> and <img onerror> in text become literal text", () => {
    const host = render(ui.html`<p>${SCRIPT}</p><div>${IMG}</div>`);
    assertInert(host);
    assert.equal(host.querySelector("p")?.textContent, SCRIPT);
    assert.equal(host.querySelector("div")?.textContent, IMG);
    assert.match(host.innerHTML, /&lt;script&gt;/);
  });

  test("quote-based attribute injection stays inside the attribute value", () => {
    const host = render(ui.html`<a class="badge sev-${QUOTES}" title='${QUOTES}' data-id="${EVIL}" href="#/incidents/${encodeURIComponent(EVIL)}">x</a>`);
    assertInert(host);
    const link = host.querySelector("a")!;
    assert.deepEqual([...link.attributes].map((attribute) => attribute.name), ["class", "title", "data-id", "href"]);
    assert.equal(link.getAttribute("class"), `badge sev-${QUOTES}`);
    assert.equal(link.getAttribute("title"), QUOTES);
    assert.equal(link.getAttribute("data-id"), EVIL);
    assert.equal(link.getAttribute("href"), `#/incidents/${encodeURIComponent(EVIL)}`);
  });

  test("a closing tag inside <textarea> cannot break out", () => {
    const payload = `</textarea>${IMG}`;
    const host = render(ui.html`<textarea id="notes">${payload}</textarea>`);
    assertInert(host);
    assert.equal(host.querySelector("textarea")?.value, payload);
  });

  test("table rows and options nest correctly and their cells hold text", () => {
    const rows = [EVIL, "two"].map((value) => ui.html`<tr><td>${value}</td></tr>`);
    const options = ["a", EVIL].map((value) => ui.html`<option value="${value}" ${ui.flag("selected", value === EVIL)}>${value}</option>`);
    const host = render(ui.html`<table><tbody>${rows}</tbody></table><select>${options}</select>`);
    assertInert(host);
    assert.equal(host.querySelectorAll("tbody > tr > td").length, 2);
    assert.equal(host.querySelector("td")?.textContent, EVIL);
    const selected = host.querySelector("option[selected]");
    assert.equal(selected?.getAttribute("value"), EVIL);
    assert.equal(host.querySelectorAll("option[selected]").length, 1);
  });

  test("URL attributes only accept same-document, same-origin, or http(s) URLs", () => {
    const hrefs = ["javascript:window.__pwned=1", " JaVaScRiPt:alert(1)", "data:text/html,<script>alert(1)</script>", "//evil.example", "/\\evil.example", "vbscript:x"];
    for (const href of hrefs) {
      const host = render(ui.html`<a href="${href}">x</a>`);
      assert.equal(host.querySelector("a")?.hasAttribute("href"), false, `refused ${href}`);
    }
    for (const href of ["#/services/a", "/api/reports/R/download", "https://sonarcloud.io/x"]) {
      assert.equal(render(ui.html`<a href="${href}">x</a>`).querySelector("a")?.getAttribute("href"), href);
    }
    assert.equal(ui.isSafeUrl("javascript:alert(1)"), false);
  });

  test("URL checks read the URL the way a browser does: tabs, newlines, and control characters cannot hide a scheme", () => {
    const disguised = [
      "/\t/evil.example",
      "/\n/evil.example",
      "\u0000//evil.example",
      "\u0001javascript:alert(1)",
      "java\tscript:alert(1)",
      "jav\nascript:alert(1)",
      " \u001f/\\evil.example",
      "https:/\\evil.example",
      "https:\\\\evil.example",
    ];
    for (const href of disguised) {
      assert.equal(ui.isSafeUrl(href), false, JSON.stringify(href));
      assert.equal(render(ui.html`<a href="${href}">x</a>`).querySelector("a")?.hasAttribute("href"), false, JSON.stringify(href));
    }
    const bad = "javascript:alert(1)";
    const others = render(
      ui.html`<img src="${bad}" alt="a"><form action="${bad}"><button formaction="${bad}">b</button></form><video poster="${bad}"></video><a ping="${bad}">p</a>`,
    );
    for (const [selector, attribute] of [["img", "src"], ["form", "action"], ["button", "formaction"], ["video", "poster"], ["a", "ping"]]) {
      assert.equal(others.querySelector(selector)?.hasAttribute(attribute), false, `${attribute} on <${selector}> refused`);
    }
    const svgLink = render(ui.html`<svg><a xlink:href="${"javascript:alert(1)"}" href="${"javascript:alert(1)"}"><text>x</text></a></svg>`);
    assert.equal(svgLink.querySelector("a")?.attributes.length, 0, "both SVG link attributes are dropped");
  });

  test("slots inside script, style, and other code or loading elements are refused", () => {
    assert.throws(() => render(ui.html`<script>${"alert(1)"}</script>`), /refusing to interpolate inside <script>/);
    assert.throws(() => render(ui.html`<style>${"body{}"}</style>`), /refusing to interpolate inside <style>/);
    assert.throws(() => render(ui.html`<svg><script>${"alert(1)"}</script></svg>`), /refusing to interpolate inside <script>/);
    assert.throws(() => render(ui.html`<iframe title="${"x"}"></iframe>`), /refusing to interpolate into <iframe>/);
    assert.throws(() => render(ui.html`<svg><set attributeName="href" to="${"javascript:alert(1)"}"></set></svg>`), /refusing to interpolate into <set>/);
    assert.throws(() => render(ui.html`<svg><animate attributeName="href" values="${"javascript:alert(1)"}"></animate></svg>`), /refusing to interpolate into <animate>/);
    assert.throws(() => render(ui.html`<img srcset="${"x 1x"}">`), /refusing to interpolate into srcset/);
    assert.throws(() => render(ui.html`<div content="${"0;url=javascript:alert(1)"}"></div>`), /refusing to interpolate into content/);
  });

  test("interpolating into event handlers, style, unquoted values, or tag position is refused", () => {
    assert.throws(() => render(ui.html`<a onclick="${"alert(1)"}">x</a>`), /refusing to interpolate into onclick/);
    assert.throws(() => render(ui.html`<a style="${"color:red"}">x</a>`), /refusing to interpolate into style/);
    assert.throws(() => render(ui.html`<a title=${"x onmouseover=alert(1)"}>x</a>`), /must be quoted/);
    assert.throws(() => render(ui.html`<a ${"onmouseover=alert(1)"}>x</a>`), /only flag\(\) can be interpolated in tag position/);
    assert.throws(() => render(ui.html`<a title="${ui.html`<b>x</b>`}">x</a>`), /only text can be interpolated into an attribute value/);
  });

  test("markup from data cannot be passed off as a template", () => {
    const forged = Object.assign([IMG], { raw: [IMG] });
    assert.throws(() => ui.html([IMG] as unknown as TemplateStringsArray), /tagged template literal/);
    assert.throws(() => ui.html(forged as unknown as TemplateStringsArray), /tagged template literal/);
    assert.throws(() => ui.flag("onclick=alert(1)", true), /invalid boolean attribute name/);
    assert.throws(() => ui.flag("onclick", true), /invalid boolean attribute name/);
    assert.throws(() => ui.flag("autofocus", true), /invalid boolean attribute name/);
  });

  test("trusted components keep rendering: icons, nested templates, and SVG charts", async () => {
    const { iconNode } = await loadIcons();
    const actions = ui.html`<button class="btn" data-action="demo-incident">${iconNode("flask-conical", 16, doc)} Demo incident</button>`;
    const bars = [1, 2].map((count) => ui.html`<g><title>${EVIL}</title><rect class="bar" height="${count}"></rect></g>`);
    const host = render(ui.html`${actions}${actions}<svg viewBox="0 0 ${600} ${160}">${bars}</svg>`);
    assertInert(host);
    const icons = host.querySelectorAll("button svg.icon");
    assert.equal(icons.length, 2, "a constant component renders every time it is used");
    assert.ok(icons[0].querySelector("path"));
    const SVG = "http://www.w3.org/2000/svg";
    const groups = host.querySelectorAll("svg > g");
    assert.equal(groups.length, 2);
    assert.equal(groups[0].namespaceURI, SVG);
    assert.equal(groups[0].querySelector("rect")?.namespaceURI, SVG);
    assert.equal(groups[0].querySelector("title")?.textContent, EVIL);
    assert.equal(host.querySelector("svg:not(.icon)")?.getAttribute("viewBox"), "0 0 600 160");
    const fallback = iconNode("toString", 16, doc);
    assert.equal(fallback.querySelector("circle")?.getAttribute("r"), "10", "unknown or inherited icon names fall back to circle-alert");
  });
});

/* ---------- The real UI, fed malicious API data ---------- */

const NOW = new Date("2026-12-21T06:00:00.000Z").toISOString();
const summary = {
  id: EVIL,
  severity: EVIL,
  title: EVIL,
  isDemo: false,
  service: EVIL,
  source: EVIL,
  status: EVIL,
  firstDetectedAt: NOW,
  occurrenceCount: 1,
  investigationStatus: EVIL,
};
const event = { category: EVIL, message: EVIL, isDemo: false, at: NOW, source: EVIL, incidentId: EVIL, investigationId: EVIL };
const legacyInvestigation = {
  id: EVIL,
  title: EVIL,
  status: EVIL,
  isDemo: false,
  origin: "nightwatch",
  safety: { note: EVIL },
  error: EVIL,
  correlation: null,
  observedFacts: [EVIL],
  hypothesis: EVIL,
  recommendations: [EVIL],
  validationSteps: [EVIL],
  omega: { state: EVIL, detail: EVIL },
  tirion: { state: EVIL, detail: EVIL, sessionId: EVIL },
  incidentId: EVIL,
  confidence: EVIL,
  affectedServices: [EVIL],
  unverifiedAssumptions: [EVIL],
  supportingEvidence: [EVIL],
  relevantFiles: [EVIL],
  timeline: [{ message: EVIL, at: NOW }],
};
const modelInvestigation = {
  ...legacyInvestigation,
  correlation: { rule: EVIL, facts: [EVIL], relatedIncidentIds: [EVIL], assessedSeverity: EVIL },
  omegaAnalysis: {
    summary: EVIL,
    hypotheses: [{ statement: EVIL, confidence: EVIL, evidenceIds: [EVIL] }],
    recommendations: [{ action: EVIL }],
    validationSteps: [EVIL],
    codeInvestigation: { requested: true, reason: EVIL },
    model: EVIL,
    toolsCalled: [EVIL],
    runId: EVIL,
    traceId: EVIL,
  },
  tirionAnalysis: {
    status: EVIL,
    target: { repository: EVIL, revision: EVIL, isDemo: false, service: EVIL },
    question: EVIL,
    sessionId: EVIL,
    error: EVIL,
    reasoning: EVIL,
    proposedFix: EVIL,
    relevantFiles: [EVIL],
    validationSteps: [EVIL],
  },
  unavailableEvidence: [{ kind: EVIL, reason: EVIL, source: "tool" }],
};

function apiResponse(method: string, path: string): { status: number; body: unknown } {
  const [route] = path.split("?");
  const ok = (body: unknown) => ({ status: 200, body });
  if (method !== "GET") return { status: 500, body: { error: EVIL } };
  if (route === "/health") return ok({ investigationsEnabled: true, liveMonitoringEnabled: false, time: NOW });
  if (route === "/dashboard") {
    return ok({
      metrics: { activeIncidents: 1, criticalIncidents: 1, servicesMonitored: 1, alertsReceived: 1, investigationsRunning: 0, investigationsCompleted: 0, demoIncidents: 0 },
      monitoring: null,
      alertsByHour: [{ hour: NOW, count: 1 }],
      services: [{ id: EVIL, name: EVIL, isDemo: false, activeIncidents: 1, lastSignalAt: NOW, health: EVIL }],
      recentIncidents: [summary],
      activity: [event],
    });
  }
  if (route === "/incidents") return ok({ incidents: [summary] });
  if (route === `/incidents/${encodeURIComponent("boom")}`) return { status: 500, body: { error: EVIL } };
  if (route.startsWith("/incidents/")) {
    return ok({
      incident: { ...summary, category: EVIL, environment: EVIL, lastSeenAt: NOW, description: EVIL, resolution: { resolvedAt: NOW, by: EVIL, note: EVIL }, labels: { [EVIL]: EVIL }, notes: `</textarea>${EVIL}` },
      timeline: [event],
      investigations: [{ id: EVIL, status: EVIL, startedAt: NOW, tirion: EVIL }],
      rawEvents: [{ receivedAt: NOW, source: EVIL, payload: { message: EVIL } }],
      allowedTransitions: [EVIL],
      related: [{ id: EVIL, title: EVIL, service: EVIL, relation: EVIL, severity: EVIL }],
      runbookChecklist: [EVIL],
    });
  }
  if (route.startsWith("/services/")) {
    return ok({
      service: {
        name: EVIL,
        health: EVIL,
        isDemo: false,
        environment: EVIL,
        monitoringSources: [EVIL],
        metrics: [{ name: EVIL, value: EVIL, unit: EVIL, source: EVIL, observedAt: NOW }],
        activeIncidents: 1,
        totalIncidents: 1,
        firstSeenAt: NOW,
        lastSignalAt: NOW,
        availability: null,
      },
      incidents: [summary],
      alerts: [event],
      healthTimeline: [event],
    });
  }
  if (route === "/services") {
    return ok({ services: [{ id: EVIL, name: EVIL, isDemo: false, health: EVIL, activeIncidents: 1, monitoringSources: [EVIL], availability: { value: EVIL, unit: EVIL }, lastSignalAt: NOW, lastAlertTitle: EVIL }] });
  }
  if (route === "/monitoring/session") {
    return ok({
      session: { status: "interrupted", startedAt: NOW, endsAt: NOW, intervalMinutes: 30, lastSuccessAt: NOW, lastFailure: { at: NOW, error: EVIL }, cycles: [{ index: 0, status: EVIL, scheduledAt: NOW, summary: EVIL, error: null, attempts: 2 }] },
      liveEnabled: false,
    });
  }
  if (route === "/demo/deployment") {
    return ok({ deployment: { state: "recorded", service: EVIL, currentVersion: EVIL, fixedVersion: EVIL, fixedRevision: EVIL, summary: EVIL, reason: EVIL } });
  }
  if (route === "/investigations") return ok({ investigations: [{ ...legacyInvestigation, kind: EVIL, findings: EVIL, omega: EVIL, tirion: EVIL }] });
  if (route === "/investigations/legacy") return ok({ investigation: legacyInvestigation });
  if (route === "/investigations/model") return ok({ investigation: modelInvestigation });
  if (route === "/activity") return ok({ activity: [event] });
  if (route === "/reports") return ok({ reports: [{ id: EVIL, title: EVIL, generatedAt: NOW, summary: { uniqueIncidents: 1, demoIncidents: 0 } }] });
  if (route.startsWith("/reports/")) {
    const markdown = [`# ${EVIL}`, `## ${EVIL}`, `- **${EVIL}** after`, `> ${EVIL}`, "| Field | Value |", "| --- | --- |", `| ${EVIL} | **bold** |`, EVIL].join("\n");
    return ok({ report: { id: EVIL, windowStart: NOW, windowEnd: NOW, markdown } });
  }
  if (route === "/integrations") {
    return ok({
      integrations: [
        { id: "prometheus", name: EVIL, role: EVIL, state: EVIL, historicalEvidenceAt: NOW, lastActivityAt: NOW, lastResult: { summary: EVIL, at: NOW } },
        { id: "omega", name: EVIL, role: EVIL, state: EVIL, detail: EVIL, lastActivityAt: NOW },
      ],
      ingestAuth: { detail: EVIL },
      ingestEnabled: false,
      investigationsEnabled: true,
      liveMonitoringEnabled: false,
      legacyAgentRunsFlagIgnored: true,
    });
  }
  if (route === "/demo/templates") return ok({ templates: [{ key: EVIL, title: EVIL }] });
  return { status: 404, body: { error: `no fixture for ${route}` } };
}

describe("web UI views with malicious API data", () => {
  let dom: JSDOM;
  let pending = 0;
  const saved: Record<string, unknown> = {};
  const GLOBALS = ["window", "document", "location", "fetch", "setTimeout", "setInterval"] as const;
  const realSetTimeout = globalThis.setTimeout;
  const realSetInterval = globalThis.setInterval;
  const main = () => dom.window.document.getElementById("main")!;
  const tick = () => new Promise<void>((done) => setImmediate(done));

  async function settle() {
    for (let quiet = 0, spins = 0; quiet < 5; spins += 1) {
      assert.ok(spins < 2000, "the UI settled");
      await tick();
      quiet = pending === 0 && !main().querySelector(".loading") ? quiet + 1 : 0;
    }
  }
  async function show(hash: string) {
    const keepAlive = realSetInterval(() => undefined, 1000);
    try {
      const changed = new Promise((done) => dom.window.addEventListener("hashchange", done, { once: true }));
      dom.window.location.hash = hash;
      await changed;
      await settle();
    } finally {
      clearInterval(keepAlive);
    }
    return main();
  }
  const pwned = () => (dom.window as unknown as { __pwned?: number }).__pwned;

  before(async () => {
    const page = (await readFile("web/index.html", "utf8")).replace(/<script[^>]*><\/script>/, "");
    dom = new JSDOM(page, { url: "http://127.0.0.1:4317/#/activity", runScripts: "dangerously" });
    for (const name of GLOBALS) saved[name] = (globalThis as Record<string, unknown>)[name];
    Object.assign(globalThis, {
      window: dom.window,
      document: dom.window.document,
      location: dom.window.location,
      setTimeout: (callback: () => void, ms?: number) => realSetTimeout(callback, ms).unref(),
      setInterval: (callback: () => void, ms?: number) => realSetInterval(callback, ms).unref(),
      fetch: async (url: string, init?: { method?: string }) => {
        pending += 1;
        try {
          await tick();
          const { status, body } = apiResponse(init?.method ?? "GET", String(url).replace(/^\/api/, ""));
          return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
        } finally {
          pending -= 1;
        }
      },
    });
    await import(pathToFileURL(resolve("web/app.js")).href);
    await settle();
  });
  after(() => {
    Object.assign(globalThis, saved);
    dom.window.close();
  });

  test("overview, navigation chrome, and the SVG alert chart render payloads as text", async () => {
    const view = await show("#/overview");
    assertInert(view);
    assert.ok(view.querySelector(".chart svg g rect"), "chart still renders");
    assert.ok(view.querySelectorAll("svg.icon").length > 0, "icons still render");
    assert.ok(view.textContent!.includes(SCRIPT));
    assertInert(dom.window.document.getElementById("nav")!);
    assertInert(dom.window.document.getElementById("sidebar-foot")!);
    assert.equal(pwned(), undefined);
  });

  test("incident detail: titles, labels, notes, raw events, and data-id attributes stay inert", async () => {
    const view = await show(`#/incidents/${encodeURIComponent(EVIL)}`);
    assertInert(view);
    assert.equal(view.querySelector("h1")?.textContent, `${EVIL} · ${EVIL}`);
    assert.equal((view.querySelector("#incident-notes") as HTMLTextAreaElement).value, `</textarea>${EVIL}`);
    assert.equal(view.querySelector('[data-action="investigate"]')?.getAttribute("data-id"), EVIL);
    assert.equal(view.querySelector('[data-action="investigate"]')?.hasAttribute("disabled"), false);
    assert.ok(view.querySelector("pre")?.textContent?.includes(JSON.stringify(EVIL).slice(1, 20)));
    assert.equal(pwned(), undefined);
  });

  test("a server error message (the line 152 sink) is rendered as text in the error banner", async () => {
    const view = await show("#/incidents/boom");
    assertInert(view);
    assert.ok(view.querySelector(".banner.error")?.textContent?.includes(EVIL));
    assert.equal(pwned(), undefined);
  });

  test("toast messages from failed actions are text", async () => {
    const view = await show(`#/incidents/${encodeURIComponent(EVIL)}`);
    view.querySelector<HTMLElement>('[data-action="investigate"]')!.dispatchEvent(new dom.window.MouseEvent("click", { bubbles: true }));
    await settle();
    const toasts = dom.window.document.getElementById("toasts")!;
    assertInert(toasts);
    assert.ok(toasts.textContent!.includes(EVIL));
    assert.equal(pwned(), undefined);
  });

  test("the search box value from the URL cannot inject attributes", async () => {
    const view = await show(`#/incidents?q=${encodeURIComponent(QUOTES)}&severity=${encodeURIComponent(EVIL)}`);
    assertInert(view);
    assert.equal(view.querySelector<HTMLInputElement>('input[data-filter="q"]')?.value, QUOTES);
    assert.equal(view.querySelectorAll("option[selected]").length, 1, "only the sort default is selected");
    assert.equal(pwned(), undefined);
  });

  test("services, investigations, activity, reports, and settings views stay inert", async () => {
    for (const hash of ["#/services", `#/services/${encodeURIComponent(EVIL)}`, "#/investigations", "#/investigations/legacy", "#/investigations/model", "#/activity", "#/settings"]) {
      const view = await show(hash);
      assertInert(view);
      assert.ok(!view.querySelector(".banner.error strong")?.textContent?.includes("Could not load"), `${hash} rendered: ${view.querySelector(".banner.error")?.textContent}`);
      assert.ok(view.textContent!.includes(SCRIPT), `${hash} shows the payload as text`);
    }
    assert.equal(pwned(), undefined);
  });

  test("the Markdown report renders headings, lists, tables, and bold text without markup injection", async () => {
    const view = await show(`#/reports/${encodeURIComponent(EVIL)}`);
    assertInert(view);
    assert.equal(view.querySelector(".banner.error"), null, view.textContent ?? "");
    const markdown = view.querySelector(".markdown")!;
    assert.equal(markdown.querySelector("h1")?.textContent, EVIL);
    assert.equal(markdown.querySelector("li strong")?.textContent, EVIL);
    assert.equal(markdown.querySelector("li")?.textContent, `${EVIL} after`);
    assert.equal(markdown.querySelector("blockquote")?.textContent, EVIL);
    assert.equal(markdown.querySelector("tbody td")?.textContent, EVIL);
    assert.equal(markdown.querySelector("tbody td strong")?.textContent, "bold");
    assert.equal(markdown.querySelector("p")?.textContent, EVIL);
    assert.equal(pwned(), undefined);
  });
});
