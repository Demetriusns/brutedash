# Council review brief — 2026-12-26 — robustness: watchdog thread death (supervision + cycle guard)

For: Warden daily build, brutedash (Tier 1 robustness fix).
Verdicts wanted: exactly APPLY / ADAPT / REJECT as first word. Word cap 120. No flattery, no hedging.

Evidence pack (verified 2026-12-26):
- Pick order: open Warden findings are 3 tier-0 environmental probes (service inactive, /api/stats unreachable, heartbeat down, all 2026-10-04) — no code fix. Staged proposals are Tier 2 / resolved records — untouched. Dependencies: live `pip index versions` today shows every pin already at latest (Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, openai 3.76.1, PyYAML 6.0.5, gunicorn 27.0.1) — no patch/minor bump available. This run uses pick (4): the "watchdog thread death" item carried in the DEVLOG next-candidates since 2026-12-24.
- History: the 2026-10-11 council review (robustness High) found unguarded dbm.start_outage/end_outage could kill Watchdog.run() forever, with "no liveness check" and the dashboard rendering the last status as if live. The DB calls were guarded then; supervision was never added.
- Head reproduction today (repo venv): Watchdog(targets=["t1|127.0.0.1"], interval=0.05) with ping_once patched to raise RuntimeError — the exception escapes run() via the pool.map result iterator (watchdog.py:144-146), the thread is dead after 0.6s (is_alive False), and wd.current() still returns {"t1": {"up": True}} — a dead watchdog looks "up" forever. ping_once itself swallows exceptions today, so this needs an unexpected cycle error (executor, bookkeeping, future code), but run() has no top-level guard and run.py restarts only the capture thread (pipeline.ensure_capture, bounded 3/hour).
- Risk score: CVSS n/a (internal robustness); internal risk LOW — no detection, DB schema, API, auth, or limiter behaviour changes; restart reuses the same targets; full suite + smoke + release gate before push.

Proposal (one focused batch):
1. netmon/watchdog.py: wrap each ping cycle in try/except — on an unexpected exception, log one stderr line via the existing _log() and keep looping (same philosophy as the 2026-10-11 DB guards). Add self.last_cycle (time.time(), set at start and after each cycle) as a liveness stamp.
2. netmon/pipeline.py: add ensure_watchdog(state, is_alive, start) mirroring ensure_capture exactly — bounded restarts (3 per 3600s window), gave_up flag, window slide resets gave_up, never raises, returns "ok" | "restarted" | "gave_up".
3. netmon/run.py: supervise the watchdog like capture — watchdog_state {thread, restarts, gave_up}, a _start_watchdog() that builds a fresh Watchdog with the original targets, starts it, and reattaches dash.watchdog; loop_state["watchdog"] passed to _monitor_loop, which calls safe_step("watchdog-watchdog", ensure_watchdog, ...) every pass (60s).
4. New tests (tests/test_council_20261226.py): cycle exception keeps the watchdog thread alive and pinging; last_cycle advances; ensure_watchdog ok / restarted / bounded gave_up / start-failure accounting, mirroring the ensure_capture tests.

Question: APPLY this batch as proposed, ADAPT (state change), or REJECT?
