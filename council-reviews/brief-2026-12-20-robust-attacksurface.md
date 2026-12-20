# Council review — brutedash daily build 2026-12-20, attacksurface inbound_evidence robustness (Tier 1)

- Objective: make `netmon/attacksurface.inbound_evidence()` skip corrupt service-port entries instead of raising, mirroring the per-row dst_port guard and `_safe_port` pattern already in the same file.
- Decision criteria: verified reproduction today; no behavior change for valid ports (ints and numeric strings still work); corrupt entries are skipped, valid entries in the same set still produce evidence; full suite + smoke + credential check + release gate pass before commit.
- Risk score: 2/10 LOW (pre-filled; defensive parsing only, no new surface, no security boundary change — invalid ports simply cannot match a flow's integer dst_port).

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Verified facts (head-checked today, 2026-12-20, at HEAD 320c7fb)

1. Pick order: (1) 3 open Warden findings are tier-0 environmental probes from 2026-10-04 (service inactive, /api/stats unreachable, heartbeat down on this dev VM); no code fix. (2) Staged proposals are resolved records / Tier 2 only — untouched. (3) Dependencies: live pip index check today — Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, PyYAML 6.0.5, openai 3.74.1, gunicorn 27.0.1 all at latest; no patch/minor bump available. So this run uses pick (4): a verified robustness fix.
2. Reproduction (venv python, today): `inbound_evidence('192.168.1.10', ['3389','bad'])` raises ValueError; `[None]` raises TypeError; `['80x']` raises ValueError. Valid inputs work: `[3389]` and `['3389']` both return `(False, [])` on an empty DB.
3. Inconsistency in the same file: the flow-row loop already guards `int(dst_port)` with `except (TypeError, ValueError): continue`, and `_safe_port()` (line ~772) returns 0 on corrupt scan-finding ports with the comment that the report must not die on one bad row. Only the service_ports set comprehension at line 386 is unguarded.
4. Caller `build_report()` already wraps the call in try/except, so production impact today is a silently degraded per-device reachability result, not a crash of the whole report — the fix makes the function itself honor its documented `(False, [])` contract for non-qualifying input.
5. Proposed change: replace the set comprehension with a loop that tries `int(p)` per entry and skips TypeError/ValueError entries. Add regression tests in a new file `tests/test_council_20261220.py`: corrupt-only set returns (False, []), mixed corrupt+valid set still finds seeded inbound evidence, None entry skipped, numeric-string port still works.
6. Baseline: full suite 1,223 tests green today before the change.

## Files that would be touched
netmon/attacksurface.py (one function), tests/test_council_20261220.py (new), plus DEVLOG/ledger bookkeeping after push.

## Question
APPLY this robustness fix as today's Tier 1 batch, ADAPT it, or REJECT it?
