#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseNdjson, scanEvents, formatText, ruleSummary, DEFAULTS } from "../src/index.js";

function usage() {
  console.log(`authlens - detection over NDJSON auth logs

usage:
  authlens scan <events.ndjson> [--json] [--fail-on-high]
       [--window <minutes>] [--brute <failures>] [--spray <users>]
  authlens rules
`);
}

const [, , command, ...rest] = process.argv;

if (command === "rules") {
  for (const r of ruleSummary()) console.log(`${r.id} ${r.severity.padEnd(6)} ${r.title}`);
  process.exit(0);
}

if (command !== "scan" || rest.length === 0) {
  usage();
  process.exit(2);
}

function num(flag, fallback) {
  const i = rest.indexOf(flag);
  if (i === -1) return fallback;
  const v = Number(rest[i + 1]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

const json = rest.includes("--json");
const failOnHigh = rest.includes("--fail-on-high");
const target = rest.find((a) => !a.startsWith("--") && Number.isNaN(Number(a)));
if (!target) {
  usage();
  process.exit(2);
}

const options = {
  windowMinutes: num("--window", DEFAULTS.windowMinutes),
  bruteForceFailures: num("--brute", DEFAULTS.bruteForceFailures),
  sprayDistinctUsers: num("--spray", DEFAULTS.sprayDistinctUsers),
};

let text;
try {
  text = readFileSync(target, "utf8");
} catch (err) {
  console.error(`authlens: cannot read ${target}: ${err.message}`);
  process.exit(2);
}

const { events, errors } = parseNdjson(text);
const report = { ...scanEvents(events, options), file: target };

if (json) {
  console.log(JSON.stringify({ ...report, parseErrors: errors }, null, 2));
} else {
  console.log(formatText(report));
  if (errors.length) {
    console.log(`\nskipped ${errors.length} unparseable line(s):`);
    for (const e of errors.slice(0, 10)) console.log(`  line ${e.line}: ${e.error}`);
  }
}

process.exit(failOnHigh && report.counts.high > 0 ? 1 : 0);
