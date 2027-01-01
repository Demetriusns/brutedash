# Council brief — ROB-R6: final capture flush can be silently abandoned at shutdown (2027-01-01)

For: brutedash daily build council, single pass. Verdict wanted: exactly one of APPLY / ADAPT / REJECT as first token. Word cap 120. No flattery, no hedging.

- Objective: ensure the final capture flush at shutdown is never silently abandoned — it either completes, or its abandonment is logged.
- Decision criteria: no silent data loss; shutdown latency stays bounded (existing 20s join budget + one 30s grace join, never unbounded); abandonment and grace-wait both logged via the existing _log(); no change to flush semantics, stop-event ownership, or callers.
- Context: brutedash Warden phase 4 daily build; Tier 1 code change in netmon/capture.py only; finding ROB-R6 (Medium) from the 2026-12-27 weekly robustness verdict; all other ROB-R items from that verdict except ROB-R4 are already shipped.

## Verified facts (head-checked at HEAD d909147)
- Weekly robustness verdict 2026-12-27, ROB-R6 (Medium): "final capture flush can be silently abandoned at shutdown (capture.py:735-739)."
- In netmon/capture.py, run_live() creates the flusher as a daemon thread (`daemon=True`) running _flush_loop(), which does one final agg.flush() after its stop event is set.
- run_live()'s finally does exactly: `flush_stop.set(); flusher.join(timeout=FLUSH_INTERVAL + 5)` — FLUSH_INTERVAL is 15, so the join budget is 20s. There is NO is_alive() check and NO log after the join.
- Therefore a final flush that takes >20s (large buffered buffers, slow/locked SQLite writes) is still running when run_live() returns; the caller proceeds to process shutdown, the daemon thread is killed mid-flush, and the buffered capture data is lost with no log line anywhere.
- flush() itself detaches buffers under a lock and writes each buffer in its own guarded try/except that logs drops — the abandonment gap is only the join timeout in run_live().

## Proposed fix (Tier 1, capture.py only)
- New module-level helper `_stop_flusher(flusher, flush_stop) -> bool`: sets flush_stop; joins with the existing budget (FLUSH_INTERVAL + 5). If the thread finished, return True silently.
- If still alive: log one stderr line via the existing _log() ("final flush still running after Ns; waiting up to FINAL_FLUSH_GRACEs more") and join once more for FINAL_FLUSH_GRACE = 30s. If it finishes, return True.
- If still alive after the grace join: log one line stating the final flush is being abandoned and buffered capture data may be lost, and return False. Shutdown is never blocked indefinitely.
- run_live()'s finally calls the helper instead of the inline set/join. No change to _flush_loop, flush(), the sniff loop, stop-event ownership, or any caller.
- Tests to add (no scapy needed; stub thread objects): finishes on first join returns True with no log; finishes during grace returns True with the waiting log; alive after both joins returns False with both logs; set() is called on the private flush_stop; source-wiring check that run_live uses the helper.

## Question
APPLY this fix + tests as described, ADAPT (say how), or REJECT?
