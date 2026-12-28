# Council brief — ROB-R1: ingest rule watermark (ts, id) (2026-12-28)

For: council seats (research / repair / engineering). Verdict wanted per
seat: APPLY / ADAPT / REJECT on the plan below, max 120 words, no
flattery, no hedging.

## Objective

Stop the ingest detection rules from silently skipping host events that
are stored late with a timestamp equal to the rule's watermark, by
making the watermark a composite (ts, id) cursor — with no change to
any other caller's behaviour and no duplicate alerts.

## Decision criteria

APPLY if: (1) the composite predicate provably returns every
not-yet-processed event with ts >= watermark ts and none already
processed; (2) legacy ts-only meta values migrate safely; (3) per-rule
dedup (cooldown / first-seen) makes the one-time boundary re-evaluation
alert-free; (4) the diff stays inside db.host_events_since + ingest
watermark plumbing + tests. ADAPT if the plan works but one criterion
needs a change you can name. REJECT if a criterion cannot be met.

## Verified facts (head-checked against source at HEAD a7bcbb7)

- netmon/ingest.py: four detection rules (check_failed_logons 4625,
  check_new_services 7045, check_usb_devices, check_defender) each read
  a ts-only watermark from meta (`_watermark()` -> float), fetch via
  `_new_events(since)` -> `db.host_events_since()` with `WHERE ts > ?`,
  and stamp `set_meta(key, str(max(ev["ts"])))`.
- Bug (weekly review 2026-12-27, ROB-R1, High): a host event stored by a
  LATER ingest pass whose ts EQUALS the stamped watermark ts is excluded
  forever by `ts > watermark` — late same-timestamp events are silently
  never evaluated by any rule.
- host_events has an autoincrement `id`; ascending fetch already orders
  `ts ASC, id ASC`. A late-stored row always has a higher id than any
  row the rule already processed.
- Existing per-rule dedup: 4625/defender use recent_alert_kind
  cooldowns; 7045/USB use first_seen tables.

## Proposed fix

1. `db.host_events_since(..., since_id=None)`: when since_id is given,
   predicate becomes `(ts > ? OR (ts = ? AND id > ?))`. Default None
   keeps every existing caller byte-identical.
2. ingest: `_watermark(key)` returns (ts, id), parsing legacy plain
   float meta as (ts, 0) and new meta as "ts:id". `_new_events` passes
   since_id through. Each rule stamps the (ts, id) of the newest event
   it actually processed (max by (ts, id)).
3. Migration effect: on the first pass after upgrade, events at exactly
   the old watermark ts are re-evaluated once (id > 0); per-rule
   cooldown/first-seen dedup suppresses duplicate alerts.
4. The existing same-ts group-completion / ceiling logic in
   `_new_events` is left unchanged (still correct; watermark lands on a
   group boundary as today).
5. New tests: late same-ts event is picked up next pass; already
   processed same-ts events are not reprocessed; legacy float watermark
   parses; composite predicate in db layer.

## Risks named

- Double-processing if the stamp is not the true max (ts, id)
  processed — mitigated: `_new_events` returns an ascending prefix.
- Events arriving with ts BELOW the watermark remain skipped (unchanged,
  out of scope).

Verdicts wanted: APPLY / ADAPT / REJECT + the single biggest risk you see.
