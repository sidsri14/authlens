import test from "node:test";
import assert from "node:assert/strict";
import {
  normaliseEvent,
  parseNdjson,
  scanEvents,
  countBySeverity,
  scoreOf,
  formatText,
  ruleSummary,
  DEFAULTS,
} from "../src/index.js";

const T0 = Date.parse("2026-12-10T10:00:00Z");
const at = (minutes) => new Date(T0 + minutes * 60000).toISOString();

const ev = (over = {}) => ({
  ts: at(0),
  user: "alice",
  ip: "203.0.113.9",
  action: "login",
  outcome: "failure",
  ...over,
});

test("normaliseEvent accepts alternate field names and lowercases outcome", () => {
  const e = normaliseEvent({ ts: at(0), username: "bob", src_ip: "198.51.100.1", result: "DENIED" });
  assert.equal(e.user, "bob");
  assert.equal(e.ip, "198.51.100.1");
  assert.equal(e.outcome, "failure");
});

test("normaliseEvent rejects events without a time or user", () => {
  assert.throws(() => normaliseEvent({ user: "x" }), TypeError);
  assert.throws(() => normaliseEvent({ ts: at(0) }), TypeError);
  assert.throws(() => normaliseEvent(null), TypeError);
});

test("parseNdjson collects events and reports bad lines", () => {
  const text = `${JSON.stringify(ev())}\n\nnot json\n${JSON.stringify(ev({ user: "bob" }))}\n`;
  const { events, errors } = parseNdjson(text);
  assert.equal(events.length, 2);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].line, 3);
});

test("A001 detects brute force at the threshold and not below it", () => {
  const below = Array.from({ length: DEFAULTS.bruteForceFailures - 1 }, (_, i) => ev({ ts: at(i) }));
  assert.equal(scanEvents(below).findings.filter((f) => f.rule === "A001").length, 0);

  const atThreshold = Array.from({ length: DEFAULTS.bruteForceFailures }, (_, i) => ev({ ts: at(i) }));
  const hits = scanEvents(atThreshold).findings.filter((f) => f.rule === "A001");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].count, DEFAULTS.bruteForceFailures);
  assert.equal(hits[0].user, "alice");
});

test("A001 ignores failures spread beyond the window", () => {
  const spread = Array.from({ length: 6 }, (_, i) => ev({ ts: at(i * 60) }));
  assert.equal(scanEvents(spread).findings.filter((f) => f.rule === "A001").length, 0);
});

test("A002 detects spraying across distinct users from one address", () => {
  const spray = Array.from({ length: DEFAULTS.sprayDistinctUsers }, (_, i) =>
    ev({ user: `user${i}`, ts: at(i) }),
  );
  const hits = scanEvents(spray).findings.filter((f) => f.rule === "A002");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].distinctUsers, DEFAULTS.sprayDistinctUsers);
});

test("A002 does not fire when one user is retried from many addresses", () => {
  const events = Array.from({ length: 6 }, (_, i) => ev({ ip: `10.0.0.${i}`, ts: at(i) }));
  assert.equal(scanEvents(events).findings.filter((f) => f.rule === "A002").length, 0);
});

test("A003 flags a success after repeated failures for the same user", () => {
  const events = [
    ...Array.from({ length: 3 }, (_, i) => ev({ ts: at(i) })),
    ev({ ts: at(4), outcome: "success" }),
  ];
  const hits = scanEvents(events).findings.filter((f) => f.rule === "A003");
  assert.equal(hits.length, 1);
  assert.equal(hits[0].priorFailures, 3);
});

test("A003 does not fire when the success comes much later", () => {
  const events = [
    ...Array.from({ length: 3 }, (_, i) => ev({ ts: at(i) })),
    ev({ ts: at(120), outcome: "success" }),
  ];
  assert.equal(scanEvents(events).findings.filter((f) => f.rule === "A003").length, 0);
});

test("A004 flags a successful privilege change and ignores failed ones", () => {
  const ok = scanEvents([ev({ action: "role_change", outcome: "success" })]).findings;
  assert.equal(ok.filter((f) => f.rule === "A004").length, 1);

  const failed = scanEvents([ev({ action: "grant_admin", outcome: "failure" })]).findings;
  assert.equal(failed.filter((f) => f.rule === "A004").length, 0);
});

test("A005 flags an admin action outside business hours in UTC", () => {
  const night = Date.parse("2026-12-10T02:30:00Z");
  const hits = scanEvents([ev({ ts: new Date(night).toISOString(), action: "rotate_key", outcome: "success" })]).findings;
  assert.equal(hits.filter((f) => f.rule === "A005").length, 1);
  assert.equal(hits.find((f) => f.rule === "A005").hourUtc, 2);
});

test("A005 does not flag an admin action during business hours", () => {
  const day = Date.parse("2026-12-10T11:00:00Z");
  const hits = scanEvents([ev({ ts: new Date(day).toISOString(), action: "rotate_key", outcome: "success" })]).findings;
  assert.equal(hits.filter((f) => f.rule === "A005").length, 0);
});

test("a clean log has no findings and a score of 100", () => {
  const events = [ev({ action: "login", outcome: "success" })];
  const r = scanEvents(events);
  assert.equal(r.findings.length, 0);
  assert.equal(r.score, 100);
  assert.equal(r.pass, true);
});

test("severity counts, score weighting and pass flag behave", () => {
  assert.deepEqual(countBySeverity([{ severity: "high" }, { severity: "low" }]), { high: 1, medium: 0, low: 1 });
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scanEvents(Array.from({ length: 5 }, (_, i) => ev({ ts: at(i) }))).pass, false);
});

test("custom thresholds are honoured", () => {
  const two = Array.from({ length: 2 }, (_, i) => ev({ ts: at(i) }));
  assert.equal(scanEvents(two, { bruteForceFailures: 2 }).findings.filter((f) => f.rule === "A001").length, 1);
  assert.equal(scanEvents(two, { bruteForceFailures: 3 }).findings.filter((f) => f.rule === "A001").length, 0);
});

test("formatText includes the rule id and a subject", () => {
  const report = scanEvents(Array.from({ length: 5 }, (_, i) => ev({ ts: at(i) })));
  const text = formatText(report);
  assert.match(text, /A001/);
  assert.match(text, /user=alice/);
  assert.match(text, /score=\d+/);
});

test("ruleSummary lists five rules", () => {
  const r = ruleSummary();
  assert.equal(r.length, 5);
  assert.deepEqual(r.map((x) => x.id), ["A001", "A002", "A003", "A004", "A005"]);
});
