# Council review brief — 2026-12-01 — Robustness H2 (retention prune wedges the monitor loop)

For: council seats (research, repair, engineering, innovation; security seat vacant).
Verdict wanted: exactly one of APPLY / ADAPT / REJECT as the first word,
then reasons. Word cap: 120 words. No flattery, no hedging.

## Verified facts (head-reproduced at HEAD a9e81d3)

- `netmon/run.py:224` calls `safe_step("retention", _retention)` with NO
  `timeout`, while ingest, nuclei, amass and weekly-scan all carry
  `timeout=DETECT_INTERVAL` (60s). `safe_step` without a timeout runs the
  function synchronously on the loop thread.
- `netmon/retention.py` `prune_once()` loops `DELETE ... LIMIT batch`
  until every expired row is gone (per table, all 9 tables in `_TABLES`);
  there is no bound on total batches or wall-clock time per pass.
- Head reproduction, scratch DB, venv python: 150,000 expired flows
  (30x the 5000 default batch) — one `prune_once()` deletes ALL of them
  (150,000 deleted, 0 remaining, 0.25s on this fast disk). The loop is
  unbounded by construction: on a legacy DB with millions of expired
  rows, plus the alerts path's double-SELECT per batch, that is minutes
  of sequential deletes during which no detection pass runs and no loop
  tick is stamped — the loop then trips its own loop-down self-alert.
- `maybe_prune()` stamps `retention_last_run_ts` after every
  `prune_once()`, so a partial pass must NOT stamp it, or the backlog
  waits a full day before resuming.

## Proposal (one focused batch)

1. `netmon/run.py`: `safe_step("retention", _retention,
   timeout=DETECT_INTERVAL)` — the same one-interval deadline as the
   other long steps; an overrun detaches to a background worker instead
   of wedging the loop.
2. `netmon/retention.py`: bound each `prune_once()` pass with a
   wall-clock budget (default 30s, configurable via
   `retention.prune_max_seconds`, clamped 5-300) checked between
   batches; when the budget is hit with expired rows remaining, stop
   and return the partial counts plus a `complete: False` signal.
   `maybe_prune()` stamps `retention_last_run_ts` only on a complete
   pass, so the next loop tick (60s later) resumes the backlog instead
   of waiting a full prune interval.
3. Tests in a new `tests/test_retention_h2.py`: (a) seed >3x batch
   expired flows with a tiny budget, assert one `maybe_prune()` returns
   within the budget with rows remaining; (b) a second call resumes and
   finishes the backlog; (c) a small backlog still completes in one
   pass and stamps `last_run_ts`.

## Question

APPLY this fix as written, ADAPT (say how), or REJECT?
