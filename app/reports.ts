import { SEVERITY_RANK, type MorningReport, type StoreData } from "./domain.js";
import { listServices } from "./queries.js";
import { recordActivity, type NightWatchStore } from "./store.js";

export function escapeMarkdown(value: string): string {
  return value.replace(/\r?\n/g, " ").replace(/([\\`*_[\]<>|#])/g, "\\$1");
}

function within(at: string | null, start: number, end: number): boolean {
  if (!at) return false;
  const value = Date.parse(at);
  return value >= start && value <= end;
}

export function buildMorningReport(data: Readonly<StoreData>, options: { readonly now: string; readonly windowHours: number; readonly id: string }): MorningReport {
  const end = Date.parse(options.now);
  const start = end - options.windowHours * 3_600_000;
  const windowStart = new Date(start).toISOString();
  const alerts = data.rawEvents.filter((event) => within(event.receivedAt, start, end));
  const incidents = data.incidents
    .filter((incident) => within(incident.firstDetectedAt, start, end) || within(incident.lastSeenAt, start, end))
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.firstDetectedAt.localeCompare(b.firstDetectedAt));
  const criticalOrHigh = incidents.filter((incident) => incident.severity === "critical" || incident.severity === "high");
  const unresolved = data.incidents.filter((incident) => incident.status !== "resolved");
  const affected = [...new Set(incidents.map((incident) => incident.service))];
  const investigations = data.investigations.filter((entry) => within(entry.endedAt ?? entry.startedAt, start, end));
  const completed = investigations.filter((entry) => entry.status === "completed");
  const session = data.monitoring;
  const cycles = session ? session.cycles.filter((cycle) => within(cycle.scheduledAt, start, end)) : [];
  const failedCycles = cycles.filter((cycle) => cycle.status === "failed" || cycle.status === "interrupted");
  const demoCount = incidents.filter((incident) => incident.isDemo).length;
  const services = listServices(data);

  const lines: string[] = [];
  lines.push(`# NightWatch Morning Report`);
  lines.push("");
  lines.push(`Window: ${windowStart} to ${options.now} (${options.windowHours} hours). Generated ${options.now}.`);
  lines.push("");
  lines.push("This report contains only events recorded by NightWatch. Hypotheses are labelled and are not confirmed root causes.");
  if (demoCount > 0) {
    lines.push("");
    lines.push(`> **DEMO DATA:** ${demoCount} incident(s) in this window were produced by the demo generator and are not real telemetry.`);
  }
  lines.push("");
  lines.push("## Executive Summary");
  lines.push("");
  lines.push(`- Alerts received: ${alerts.length}`);
  lines.push(`- Unique incidents: ${incidents.length}`);
  lines.push(`- Critical or high incidents: ${criticalOrHigh.length}`);
  lines.push(`- Services affected: ${affected.length}`);
  lines.push(`- Investigations completed: ${completed.length}`);
  lines.push(`- Unresolved incidents (all time): ${unresolved.length}`);
  lines.push("");
  lines.push("## Monitoring Coverage");
  lines.push("");
  if (!session || cycles.length === 0) {
    lines.push("No monitoring session cycles were recorded in this window.");
  } else {
    const succeeded = cycles.filter((cycle) => cycle.status === "succeeded").length;
    const skipped = cycles.filter((cycle) => cycle.status === "skipped").length;
    lines.push(`- Session status: ${session.status} (started ${session.startedAt}, scheduled to end ${session.endsAt})`);
    lines.push(`- Cycles in window: ${cycles.length} (succeeded ${succeeded}, failed or interrupted ${failedCycles.length}, skipped ${skipped})`);
    lines.push(`- Last successful cycle: ${session.lastSuccessAt ?? "none"}`);
  }
  lines.push("");
  lines.push("## Incidents");
  lines.push("");
  if (incidents.length === 0) {
    lines.push("No incidents were detected in this window.");
  } else {
    lines.push("| ID | Severity | Status | Service | Source | First detected | Occurrences | Title |");
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const incident of incidents) {
      lines.push(
        `| ${incident.id} | ${incident.severity} | ${incident.status} | ${escapeMarkdown(incident.service)} | ${incident.source}${incident.isDemo ? " (demo)" : ""} | ${incident.firstDetectedAt} | ${incident.occurrenceCount} | ${escapeMarkdown(incident.title)} |`,
      );
    }
  }
  lines.push("");
  lines.push("## Critical Issues");
  lines.push("");
  if (criticalOrHigh.length === 0) {
    lines.push("No critical or high incidents in this window.");
  } else {
    for (const incident of criticalOrHigh) {
      const resolution = incident.resolution ? `resolved ${incident.resolution.resolvedAt} by ${incident.resolution.by}` : "not resolved";
      lines.push(`- **${incident.id}** (${incident.severity}) ${escapeMarkdown(incident.title)} on ${escapeMarkdown(incident.service)}: ${incident.status}, ${resolution}.`);
    }
  }
  lines.push("");
  lines.push("## Service Health (current)");
  lines.push("");
  if (services.length === 0) {
    lines.push("No services have reported signals yet.");
  } else {
    for (const service of services) {
      lines.push(`- ${escapeMarkdown(service.name)}: ${service.health}, ${service.activeIncidents} active incident(s), last signal ${service.lastSignalAt}${service.isDemo ? " (demo)" : ""}`);
    }
  }
  lines.push("");
  lines.push("## Investigations");
  lines.push("");
  if (investigations.length === 0) {
    lines.push("No investigations ran in this window.");
  }
  for (const investigation of investigations) {
    lines.push(`### ${investigation.id}: ${escapeMarkdown(investigation.title)}`);
    lines.push("");
    lines.push(`Status: ${investigation.status}. Omega: ${investigation.omega.state}. Tirion: ${investigation.tirion.state}.${investigation.isDemo ? " Based on demo data." : ""}`);
    lines.push("");
    if (investigation.observedFacts.length > 0) {
      lines.push("**Observed facts**");
      lines.push("");
      for (const fact of investigation.observedFacts) lines.push(`- ${escapeMarkdown(fact)}`);
      lines.push("");
    }
    if (investigation.hypothesis) {
      lines.push("**Hypothesis (model-generated, unconfirmed)**");
      lines.push("");
      lines.push(escapeMarkdown(investigation.hypothesis));
      lines.push("");
    }
    if (investigation.error) {
      lines.push(`**Failure:** ${escapeMarkdown(investigation.error)}`);
      lines.push("");
    }
  }
  lines.push("## Recommended Actions");
  lines.push("");
  const recommendations = completed.flatMap((entry) => entry.recommendations.map((text) => ({ id: entry.id, text })));
  if (recommendations.length === 0 && unresolved.length === 0) {
    lines.push("No actions are pending.");
  }
  for (const recommendation of recommendations) {
    lines.push(`- (${recommendation.id}, model-generated, requires human review) ${escapeMarkdown(recommendation.text)}`);
  }
  if (unresolved.length > 0) {
    lines.push(`- Review the ${unresolved.length} unresolved incident(s) listed below and confirm ownership.`);
  }
  lines.push("");
  lines.push("## Unresolved Items");
  lines.push("");
  if (unresolved.length === 0) {
    lines.push("No unresolved incidents.");
  }
  for (const incident of unresolved) {
    lines.push(`- ${incident.id} (${incident.severity}, ${incident.status}) ${escapeMarkdown(incident.title)} on ${escapeMarkdown(incident.service)}${incident.isDemo ? " (demo)" : ""}`);
  }
  lines.push("");
  lines.push("## Failed Monitoring Cycles");
  lines.push("");
  if (!session) {
    lines.push("No monitoring session has been recorded.");
  } else if (failedCycles.length === 0) {
    lines.push("No failed or interrupted cycles in this window.");
  }
  for (const cycle of failedCycles) {
    lines.push(`- Cycle ${cycle.index + 1} scheduled ${cycle.scheduledAt}: ${cycle.status} after ${cycle.attempts} attempt(s). ${escapeMarkdown(cycle.error ?? "")}`);
  }
  lines.push("");
  lines.push("## Evidence References");
  lines.push("");
  lines.push(`- Incident records: ${incidents.map((incident) => incident.id).join(", ") || "none"}`);
  lines.push(`- Raw events in window: ${alerts.length}`);
  const refs = investigations.flatMap((entry) => entry.supportingEvidence.filter((text) => /evidence|report/i.test(text)));
  lines.push(`- Investigation evidence: ${refs.length > 0 ? refs.map(escapeMarkdown).join("; ") : "none"}`);
  lines.push("");
  lines.push("## Data Caveats");
  lines.push("");
  lines.push("- Uptime and resolution-time figures are not reported because NightWatch has not recorded the data needed to compute them.");
  lines.push("- SonarCloud findings are code-quality signals, not production outages.");
  if (demoCount > 0) {
    lines.push("- Demo incidents are included above and marked (demo).");
  }
  lines.push("");

  return {
    id: options.id,
    generatedAt: options.now,
    windowStart,
    windowEnd: options.now,
    title: `Morning report ${options.now.slice(0, 10)}`,
    markdown: lines.join("\n"),
    summary: {
      alertsReceived: alerts.length,
      uniqueIncidents: incidents.length,
      criticalOrHigh: criticalOrHigh.length,
      servicesAffected: affected.length,
      investigationsCompleted: completed.length,
      unresolvedIncidents: unresolved.length,
      failedCycles: session ? failedCycles.length : null,
      demoIncidents: demoCount,
    },
  };
}

export async function generateMorningReport(
  store: NightWatchStore,
  options: {
    readonly windowHours?: unknown;
    readonly now?: string;
    /** Runs inside the same store write as the report, so callers can link it atomically. */
    readonly onGenerated?: (data: StoreData, report: MorningReport) => void;
  } = {},
): Promise<MorningReport> {
  const windowHours =
    typeof options.windowHours === "number" && Number.isFinite(options.windowHours) && options.windowHours >= 1 && options.windowHours <= 72
      ? Math.round(options.windowHours)
      : 12;
  const now = options.now ?? new Date().toISOString();
  return store.mutate((data) => {
    data.sequence.report += 1;
    const report = buildMorningReport(data, { now, windowHours, id: `RPT-${String(data.sequence.report).padStart(4, "0")}` });
    data.reports.push(report);
    if (data.reports.length > 100) data.reports.splice(0, data.reports.length - 100);
    recordActivity(data, {
      at: now,
      category: "report",
      source: "nightwatch",
      message: `Morning report ${report.id} generated (${report.summary.uniqueIncidents} incident(s), ${report.summary.alertsReceived} alert(s))`,
    });
    options.onGenerated?.(data, report);
    return report;
  });
}
