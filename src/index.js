import { RULES, DEFAULTS, ruleSummary } from "./rules.js";

const WEIGHT = { high: 10, medium: 5, low: 2 };

/** Normalise and validate one event object. */
export function normaliseEvent(raw) {
  if (!raw || typeof raw !== "object") throw new TypeError("event must be an object");
  const ts = raw.ts instanceof Date ? raw.ts.getTime() : Date.parse(raw.ts);
  if (Number.isNaN(ts)) throw new TypeError(`event has no parseable ts: ${JSON.stringify(raw.ts)}`);
  const user = raw.user ?? raw.username ?? raw.subject;
  if (typeof user !== "string" || user.length === 0) throw new TypeError("event has no user");
  const outcomeRaw = String(raw.outcome ?? raw.result ?? "").toLowerCase();
  const outcome =
    outcomeRaw === "failure" || outcomeRaw === "fail" || outcomeRaw === "denied"
      ? "failure"
      : outcomeRaw === "success" || outcomeRaw === "ok" || outcomeRaw === "allowed"
        ? "success"
        : "other";
  return {
    ts,
    user,
    ip: raw.ip ?? raw.src_ip ?? null,
    action: raw.action ?? raw.event ?? "",
    outcome,
    country: raw.country ?? null,
    actor: raw.actor ?? null,
  };
}

export function parseNdjson(text) {
  if (typeof text !== "string") throw new TypeError("input must be a string");
  const events = [];
  const errors = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (line === "") continue;
    try {
      events.push(normaliseEvent(JSON.parse(line)));
    } catch (err) {
      errors.push({ line: i + 1, error: err.message });
    }
  }
  return { events, errors };
}

export function scanEvents(events, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  // Accept both already-normalised events (numeric ts) and raw log objects.
  const normalised = events.map((e) => (typeof e?.ts === "number" ? e : normaliseEvent(e)));
  const findings = [];
  for (const rule of RULES) {
    let produced = [];
    try {
      produced = rule.detect(normalised, opts) ?? [];
    } catch {
      produced = [];
    }
    findings.push(...produced);
  }
  return {
    schema: "authlens/report/v1",
    events: normalised.length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((s, f) => s + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatText(report) {
  const lines = [];
  lines.push(
    `authlens ${report.schema} events=${report.events} score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  );
  for (const f of report.findings) {
    const subject = f.user ? `user=${f.user}` : f.ip ? `ip=${f.ip}` : "global";
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${subject} :: ${f.title}`);
    if (f.at) lines.push(`  at ${f.at}`);
    if (f.ip && f.user) lines.push(`  ip ${f.ip}`);
    if (f.count) lines.push(`  ${f.count} failures in ${f.windowMinutes} min`);
    if (f.distinctUsers) lines.push(`  ${f.distinctUsers} distinct users targeted`);
    if (f.priorFailures) lines.push(`  ${f.priorFailures} failures before this success`);
    if (f.action) lines.push(`  action ${f.action}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export { RULES, DEFAULTS, ruleSummary };
