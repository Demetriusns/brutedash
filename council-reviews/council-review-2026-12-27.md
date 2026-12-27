# Council review 2026-12-27 — head synthesis

Weekly standing session. 3 independent reviewer subagents convened in
parallel (security, plain-language UX, robustness), each returning
structured, source-verified verdicts at HEAD d0ef784. Verdict files:
review-2026-12-27-security-verdict.md, review-2026-12-27-ux-verdict.md,
review-2026-12-27-robust-verdict.md (same directory).

All three seats: NEEDS WORK. No Critical findings this cycle.

## Top findings by seat

- Security: no new Critical/High. Known deferred HIGH-1 (prompt
  injection via LAN-poisoned alert text into all three LLM sinks)
  confirmed STILL PRESENT exactly as deferred — stays open. Next real
  hardening: M-1 cleartext LAN session, M-2 CSP unsafe-inline.
- UX: H1 config.yaml settings dead-ends (feature-sized, staged since
  prior cycles), H2/H3 jargon headings and reports vocabulary, M1
  alert cards leaking raw status/detail.
- Robustness: ROB-7 (High) config cache keyed on mtime only; ROB-R1
  (High) ingest watermark drops same-timestamp late events; ROB-R2
  (High) Windows ping verdict is return-code-only; R3-R7 Mediums,
  R8 Low.

## Quorum mapping

The shipped batch is one coherent surface: liveness signals the
product trusts that can silently lie. ROB-7 was already the recorded
next candidate from the 2026-12-27 daily build (prior council
agreement) and is re-flagged High this cycle; ROB-R2 and ROB-R5 are
single-seat findings re-verified by the head against source
(watchdog.py:86-97 discards captured output; threatintel.py:528
t.start() outside any try, slot released only inside the worker) and
adopted on head agreement per the standing pattern for disjoint
lenses (see council-review-2026-11-22). UX H1 touches the same
config surface from the user side and corroborates that config
handling is this cycle's weak spot; its fix is feature-sized and
stays staged.

## SHIPPED (this batch) — "trusted signals must not lie"

1. **ROB-7 (High)** — netmon/config.py: load_cached() now keys on
   _stat_key() = (st_mtime_ns, st_size, st_ino, st_ctime_ns) plus the
   existing BRUTEDASH_* env fingerprint. A timestamp-preserving
   replacement (cp -p, robocopy /COPYALL, archive extraction) is
   re-read instead of served stale forever. Same fix class as ROB-6.
2. **ROB-R2 (High)** — netmon/watchdog.py: ping_once() verdict now
   goes through _ping_replied(): return code AND output must agree.
   "unreachable"/"timed out" output is down even at rc 0; Windows
   requires a TTL= echo reply, POSIX requires "bytes from"/TTL.
   Empty output falls back to the return code.
3. **ROB-R5 (Medium)** — netmon/threatintel.py: reverse_dns() wraps
   Thread.start() in try/except; on failure it releases the
   semaphore slot, writes the short negative-cache entry, and
   returns "" instead of leaking the slot and raising into the
   dashboard caller.

Tests: tests/test_council_20261227_weekly.py (10 tests) —
preserved-mtime different-size and same-size/new-inode config
replacements re-read, unchanged file still cached; Windows/POSIX
canned ping outputs (unreachable at rc 0 is down, real replies up,
nonzero rc down); exploding Thread.start() returns "", writes the
negative cache, and leaks no semaphore slot.

## STAGED for next cycle (verified, not this batch)

- ROB-R1 (High): ingest watermark (ts, id) — larger change across
  five call sites; deserves its own batch with dedup analysis.
- ROB-R3/R4/R6/R7 (Medium), ROB-R8 (Low): ingest failed-parse
  stamping, lan_subnet VPN pick, capture flush abandonment,
  restarted-watchdog shutdown.
- Security HIGH-1 (deferred, still open), M-1, M-2; UX H1-H3, M1-M5
  (H1 feature-sized: in-dashboard settings controls).
