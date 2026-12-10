# authlens

Detection over NDJSON authentication logs. It reads one event per line and
reports brute force, password spraying, a success that follows repeated failures,
privilege changes, and administrative actions outside business hours.

This is a **rules engine for log review**. It works on whatever events you feed
it, has no baseline learning, no correlation across services and no idea which
accounts are privileged in your environment. A clean report means "no rule
matched these events", not "no intrusion happened".

## Event format

One JSON object per line. `ts` and `user` are required; aliases are accepted.

```json
{"ts":"2026-12-10T02:01:00Z","user":"alice","ip":"203.0.113.9","action":"login","outcome":"failure"}
```

| field | aliases | notes |
|---|---|---|
| `ts` | | ISO-8601 string or epoch millis |
| `user` | `username`, `subject` | required |
| `ip` | `src_ip` | used by A001 and A002 |
| `action` | `event` | free text, matched case-insensitively |
| `outcome` | `result` | `success`/`ok`/`allowed`, `failure`/`fail`/`denied`, else `other` |

Unparseable lines are skipped and counted, never silently dropped.

## Run

Node 20+, no dependencies:

```sh
node bin/authlens.js scan <events.ndjson>
node bin/authlens.js scan <events.ndjson> --json
node bin/authlens.js scan <events.ndjson> --fail-on-high
node bin/authlens.js scan <events.ndjson> --window 5 --brute 3 --spray 4
node bin/authlens.js rules
```

`--fail-on-high` exits 1 when any `high` finding exists, so it can gate a
pipeline.

## Rules

| id | severity | detection |
|---|---|---|
| A001 | high | ≥5 failures for one user from one IP inside 10 minutes |
| A002 | high | ≥5 distinct users failing from one IP inside 10 minutes |
| A003 | medium | a success for a user with ≥3 failures in the preceding 10 minutes |
| A004 | high | a successful `role_change`/`grant`/`privilege`/`add_admin`/`sudoers` action |
| A005 | low | a successful admin action outside 07:00–21:00 UTC |

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

`examples/attack.ndjson` contains a brute force, a takeover, a role change and a
spray:

```sh
$ node bin/authlens.js scan examples/attack.ndjson
events=13 score=63 high=3 medium=1 low=1 pass=false
HIGH A001 user=alice :: Brute force against one account from one address
  5 failures in 10 min
HIGH A002 ip=192.0.2.44 :: Password spraying from one address across many accounts
  5 distinct users targeted
MEDIUM A003 user=alice :: Successful sign-in shortly after repeated failures
HIGH A004 user=rolebot :: Privilege granted or role changed
LOW A005 user=rolebot :: Administrative action outside business hours
```

## Tests

```sh
npm test
```

17 tests cover threshold edges, window boundaries, false-positive guards (one
user across many IPs, a late success), outcome and field normalisation, parse
error reporting, scoring, custom thresholds and output formatting.

## Limits

- Business hours are evaluated in **UTC** because the log has no per-user timezone.
- Thresholds are fixed defaults, not per-environment baselines.
- No cross-service correlation, no entity resolution, no allow-lists.
- A001/A002 use a sliding window per anchor event; overlapping clusters report once.
- Not a replacement for a SIEM or an EDR; it is a portable first pass.

## License

MIT
