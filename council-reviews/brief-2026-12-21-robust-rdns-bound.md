# Council review — brutedash daily build 2026-12-21, reverse_dns thread bound (Tier 1)

- Objective: bound the number of concurrent in-flight reverse-DNS lookup threads in `netmon/threatintel.reverse_dns()` (robustness M3, deferred from the 2026-12-20 weekly council review), so a slow/broken resolver cannot accumulate unbounded daemon threads.
- Decision criteria: verified reproduction today; no behavior change for completed lookups (positive 7-day cache and short negative cache unchanged); when the in-flight cap is saturated, return "" and write the existing short-TTL negative cache instead of spawning another thread; full suite + smoke + credential check + release gate pass before commit.
- Risk score: 2/10 LOW (pre-filled; concurrency bound only, no new network reach, no security boundary change — worst case under saturation is a temporarily missing hostname, already the timeout outcome today).

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Verified facts (head-checked today, 2026-12-21, at HEAD 31d4624)

1. Pick order: (1) 3 open Warden findings are tier-0 environmental probes from 2026-10-04 (service inactive, /api/stats unreachable, heartbeat down on this dev VM); no code fix. (2) Staged proposals are resolved records / Tier 2 only — untouched. (3) Dependencies: live pip index check today — openai 3.74.1 and Flask 3.1.3 at latest (all pins verified at latest 2026-12-20); no patch/minor bump available. So this run uses pick (4): the deferred robustness M3 fix from the 2026-12-20 weekly review.
2. Current code (threatintel.py:428-479): `reverse_dns()` spawns one new daemon thread per uncached IP, joins it for 3.0s, and returns. If `socket.gethostbyaddr` blocks past 3s, the thread keeps running with no bound, no registry, and no cap.
3. Reproduction (venv python, today, gethostbyaddr mocked to sleep 30s, in-memory meta cache): 3 lookups for distinct IPs each returned "" after ~3s and left 3 lingering lookup threads alive (active_count 1 -> 4). N distinct uncached IPs on a dead resolver = N lingering threads, unbounded.
4. Caller: dashboard.py:3361 calls reverse_dns once per external IP shown in a device/intel view, so a page over many external IPs on a broken resolver is exactly the accumulation path.
5. Proposed change: module-level `threading.BoundedSemaphore(4)` (`_RDNS_MAX_INFLIGHT = 4`). reverse_dns acquires non-blocking before spawning; on failure to acquire it writes the existing negative-cache payload (neg=True, 10-minute TTL) and returns "". The worker releases the semaphore in a finally block. Cache TTLs, the 3s join, return values, and the definitive/negative distinction for completed lookups are unchanged.
6. Tests: new file tests/test_council_20261221.py — saturated semaphore returns "" without spawning a thread and negative-caches; a completed lookup still returns and caches the hostname; a timed-out lookup releases its slot only when the worker finishes (semaphore value restored). Baseline: 1,233 tests green at HEAD.

## Files that would be touched
netmon/threatintel.py (reverse_dns + one module constant/semaphore), tests/test_council_20261221.py (new), plus DEVLOG/ledger bookkeeping after push.

## Question
APPLY this thread-bound fix as today's Tier 1 batch, ADAPT it, or REJECT it?
