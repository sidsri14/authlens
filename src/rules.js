// Detection rules for authlens.
//
// Input is a list of normalised auth events:
//   { ts, user, ip, action, outcome, country? }
// Every rule is deterministic over that list and returns findings with the
// evidence that produced them. This is a rules engine for log review, not a
// complete detection product: see the README limits.

export const DEFAULTS = {
  windowMinutes: 10,
  bruteForceFailures: 5,
  sprayDistinctUsers: 5,
  successAfterFailures: 3,
  businessStartHour: 7, // inclusive, local-vs-UTC limit stated in README
  businessEndHour: 21, // exclusive
};

const FAIL = "failure";
const OK = "success";

function minutes(ts) {
  return Math.floor(ts / 60000);
}

function inWindow(a, b, windowMinutes) {
  return Math.abs(minutes(a) - minutes(b)) <= windowMinutes;
}

export const RULES = [
  {
    id: "A001",
    severity: "high",
    title: "Brute force against one account from one address",
    detect(events, opts) {
      const findings = [];
      const groups = new Map();
      for (const e of events) {
        if (e.outcome !== FAIL) continue;
        const key = `${e.user}\u0000${e.ip}`;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(e);
      }
      for (const [key, list] of groups) {
        for (let i = 0; i < list.length; i += 1) {
          const start = list[i];
          const cluster = list.filter((e) => inWindow(e.ts, start.ts, opts.windowMinutes));
          if (cluster.length >= opts.bruteForceFailures) {
            const [user, ip] = key.split("\u0000");
            findings.push({
              rule: "A001",
              severity: "high",
              title: RULES[0].title,
              user,
              ip,
              count: cluster.length,
              windowMinutes: opts.windowMinutes,
              firstSeen: new Date(Math.min(...cluster.map((e) => e.ts))).toISOString(),
              lastSeen: new Date(Math.max(...cluster.map((e) => e.ts))).toISOString(),
            });
            break; // one finding per user/ip pair
          }
        }
      }
      return findings;
    },
  },
  {
    id: "A002",
    severity: "high",
    title: "Password spraying from one address across many accounts",
    detect(events, opts) {
      const findings = [];
      const byIp = new Map();
      for (const e of events) {
        if (e.outcome !== FAIL || !e.ip) continue;
        if (!byIp.has(e.ip)) byIp.set(e.ip, []);
        byIp.get(e.ip).push(e);
      }
      for (const [ip, list] of byIp) {
        for (let i = 0; i < list.length; i += 1) {
          const cluster = list.filter((e) => inWindow(e.ts, list[i].ts, opts.windowMinutes));
          const users = new Set(cluster.map((e) => e.user));
          if (users.size >= opts.sprayDistinctUsers) {
            findings.push({
              rule: "A002",
              severity: "high",
              title: RULES[1].title,
              ip,
              distinctUsers: users.size,
              windowMinutes: opts.windowMinutes,
              users: [...users].sort().slice(0, 20),
            });
            break;
          }
        }
      }
      return findings;
    },
  },
  {
    id: "A003",
    severity: "medium",
    title: "Successful sign-in shortly after repeated failures",
    detect(events, opts) {
      const findings = [];
      const sorted = [...events].sort((a, b) => a.ts - b.ts);
      for (let i = 0; i < sorted.length; i += 1) {
        const e = sorted[i];
        if (e.outcome !== OK) continue;
        const prior = sorted
          .slice(0, i)
          .filter(
            (p) =>
              p.user === e.user &&
              p.outcome === FAIL &&
              p.ts <= e.ts &&
              inWindow(p.ts, e.ts, opts.windowMinutes),
          );
        if (prior.length >= opts.successAfterFailures) {
          findings.push({
            rule: "A003",
            severity: "medium",
            title: RULES[2].title,
            user: e.user,
            ip: e.ip ?? null,
            priorFailures: prior.length,
            windowMinutes: opts.windowMinutes,
            at: new Date(e.ts).toISOString(),
          });
        }
      }
      return findings;
    },
  },
  {
    id: "A004",
    severity: "high",
    title: "Privilege granted or role changed",
    detect(events) {
      const findings = [];
      for (const e of events) {
        const action = String(e.action ?? "").toLowerCase();
        const grants = /(role[_-]?change|grant|privilege|add[_-]?admin|sudoers|set[_-]?admin)/.test(action);
        if (!grants) continue;
        if (e.outcome === FAIL) continue;
        findings.push({
          rule: "A004",
          severity: "high",
          title: RULES[3].title,
          user: e.user,
          ip: e.ip ?? null,
          action: e.action,
          at: new Date(e.ts).toISOString(),
          actor: e.actor ?? e.user,
        });
      }
      return findings;
    },
  },
  {
    id: "A005",
    severity: "low",
    title: "Administrative action outside business hours",
    detect(events, opts) {
      const findings = [];
      for (const e of events) {
        const action = String(e.action ?? "").toLowerCase();
        const admin = /(admin|sudo|root|role[_-]?change|grant|delete[_-]?user|rotate[_-]?key)/.test(action);
        if (!admin || e.outcome === FAIL) continue;
        const hour = new Date(e.ts).getUTCHours();
        if (hour < opts.businessStartHour || hour >= opts.businessEndHour) {
          findings.push({
            rule: "A005",
            severity: "low",
            title: RULES[4].title,
            user: e.user,
            ip: e.ip ?? null,
            action: e.action,
            hourUtc: hour,
            at: new Date(e.ts).toISOString(),
          });
        }
      }
      return findings;
    },
  },
];

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
