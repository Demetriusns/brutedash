# Council brief — ROB-R7: restarted watchdog is never stopped on shutdown (2026-12-30)

For: council seats (research / repair / innovation / engineering). Verdict wanted per
seat: APPLY / ADAPT / REJECT on the plan below, max 120 words, no
flattery, no hedging.

## Objective

On shutdown, stop the watchdog thread that is actually in service — not
only the original Watchdog object — so a watchdog restarted by the
monitor loop does not keep pinging and writing status/outage rows while
the process is shutting down.

## Decision criteria

APPLY if: (1) shutdown stops the current watchdog held in
watchdog_state["thread"], which pipeline.ensure_watchdog replaces on a
restart; (2) the original watchdog is also stopped when it differs from
the current one (stopping a dead thread's event is harmless); (3) a
missing/None current watchdog and a stop() that raises never break
shutdown or prevent the other watchdog from being stopped; (4) no change
to Watchdog, pipeline.ensure_watchdog, restart bounds, or dashboard
status handling; (5) the diff stays inside netmon/run.py + tests.
ADAPT if the plan works but one criterion needs a change you can name.
REJECT if a criterion cannot be met.

## Verified facts (head-checked against source at HEAD 1e3d816)

- netmon/run.py main() finally block (~544): `watchdog.stop()` — the
  name `watchdog` is the ORIGINAL Watchdog created before the monitor
  loop starts; it is never rebound.
- netmon/run.py (~425-438): watchdog_state = {"thread": watchdog, ...};
  _start_watchdog() builds a fresh Watchdog, starts it, reattaches it
  to the dashboard (dash.watchdog = w). pipeline.ensure_watchdog
  (netmon/pipeline.py:773-822) stores that fresh object in
  state["thread"] on a restart — the finally block never reads it.
- netmon/watchdog.py Watchdog.stop() (line 150) only sets its own
  _stop_event; run() waits on that event. A restarted watchdog whose
  stop() is never called keeps cycling until process exit (it is a
  daemon thread, so this is a shutdown-correctness / stray-DB-writes
  defect, not a hang).
- Weekly council review 2026-12-27 (review-2026-12-27-robust-verdict.md)
  flagged this as ROB-R7, Medium: "restarted watchdog is never stopped
  on shutdown (run.py:432-438,544)".

## Proposed fix

1. Add a small helper in netmon/run.py:
   `_stop_watchdogs(state, fallback=None)` — collects state["thread"]
   (if any) plus the fallback when it is a different object, calls
   stop() on each inside its own try/except, never raises.
2. main()'s finally calls `_stop_watchdogs(watchdog_state, watchdog)`
   instead of `watchdog.stop()`.
3. New tests (fake watchdogs recording stop() calls): the restarted
   (current) watchdog is stopped; the original is stopped when no
   restart happened and also when it differs from the current one;
   None state thread is safe; a raising stop() does not raise and does
   not skip the other watchdog; a source check confirms main()'s
   finally wires the helper.

## Risks named

- Stopping the original as well as the current one is belt-and-braces:
  if state["thread"] somehow diverges without a restart, both events
  get set. stop() is idempotent (Event.set), so this is harmless.
- Helper swallows stop() errors: shutdown must not fail over a pinger;
  the error path is a thread that is already misbehaving, and the
  process is exiting anyway.

Verdicts wanted: APPLY / ADAPT / REJECT + the single biggest risk you see.
