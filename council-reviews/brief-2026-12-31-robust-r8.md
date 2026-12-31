# Council brief — ROB-R8: descending host-event reads need an id tiebreaker (2026-12-31)

For: brutedash daily build council, single pass. Verdict wanted: exactly one of APPLY / ADAPT / REJECT as first token. Word cap 120. No flattery, no hedging.

## Verified facts (head-checked at HEAD 2d21595)
- Weekly robustness verdict 2026-12-27, ROB-R8 (Low): "descending host-event reads have no id tiebreaker (db.py:2934)."
- In netmon/db.py, host_events_since(): `order = "ts ASC, id ASC" if ascending else "ts DESC"`. Ascending already has the id tiebreaker; descending does not.
- host_events has second-granularity ts; many rows can share one ts. Without a secondary key, SQLite order among equal-ts rows in a DESC read is unspecified, so LIMIT/OFFSET paging in the dashboard's newest-first view can repeat or skip rows across pages, and the order is not the exact reverse of the ascending (ts,id) cursor order established by ROB-R1 (2026-12-28).
- Proposed fix (Tier 1, one line): change descending order to "ts DESC, id DESC". The ORDER BY text remains one of two fixed strings chosen by a bool — never caller-supplied SQL. No schema, predicate, or caller change.
- Tests to add: insert rows sharing one ts, assert descending returns ids in strictly descending order and is the exact reverse of ascending; assert LIMIT/OFFSET paging over equal-ts rows yields each row exactly once.

## Question
APPLY this one-line fix + tests as described, ADAPT (say how), or REJECT?
