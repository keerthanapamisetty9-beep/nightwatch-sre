import { SEVERITY_RANK, type Incident, type Severity, type StoreData } from "./domain.js";

export const CORRELATION_RULE = "Active incidents on the same service or first detected within one hour, excluding code-quality findings and resolved incidents; demo and live data are never mixed.";

export function correlate(
  data: Readonly<StoreData>,
  incident: Incident,
): { related: Incident[]; facts: string[]; severity: Severity; services: string[] } {
  const detected = Date.parse(incident.firstDetectedAt);
  const related = data.incidents.filter(
    (entry) =>
      entry.id !== incident.id &&
      entry.isDemo === incident.isDemo &&
      entry.status !== "resolved" &&
      entry.category !== "code-quality" &&
      (entry.service === incident.service || Math.abs(Date.parse(entry.firstDetectedAt) - detected) <= 60 * 60 * 1000),
  );
  const services = [...new Set([incident.service, ...related.map((entry) => entry.service)])];
  const severity = [incident, ...related].reduce<Severity>(
    (worst, entry) => (SEVERITY_RANK[entry.severity] > SEVERITY_RANK[worst] ? entry.severity : worst),
    incident.severity,
  );
  const facts = [
    `${incident.id} "${incident.title}" was reported by ${incident.source} for service ${incident.service} (${incident.environment}).`,
    `First detected ${incident.firstDetectedAt}; last seen ${incident.lastSeenAt}; ${incident.occurrenceCount} occurrence(s).`,
    `Reported severity: ${incident.severity}. Category: ${incident.category}.`,
    related.length > 0
      ? `${related.length} other active incident(s) on the same service or within one hour: ${related.map((entry) => `${entry.id} (${entry.service}, ${entry.severity})`).join(", ")}.`
      : "No other active incidents on the same service or within one hour.",
    ...(incident.isDemo ? ["This incident is DEMO DATA, not real telemetry."] : []),
  ];
  return { related, facts, severity, services };
}
