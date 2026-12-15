# Council review — brutedash daily build 2026-12-15, dependency batch (Tier 1)

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Objective
Apply dependency step (3) of the daily pick order: PyYAML patch bump.
No other changes.

## Proposed change (Tier 1: dependency patch bump)

`requirements.txt`: `PyYAML==6.0.4` -> `PyYAML==6.0.5`, and update the
pin's trailing comment to describe 6.0.5. No code changes.

## Verified facts (head-checked today, 2026-12-15, at HEAD 4b64c98)

1. Live PyPI check today (`pip index versions`): PyYAML latest is
   6.0.5, released 2026-12-15; pinned 6.0.4. Other pins: Flask 3.1.3,
   Werkzeug 3.1.9, scapy 2.8.0, gunicorn 27.0.1 all at latest. openai
   3.69.1 exists over the 3.68.0 pin — a separate minor batch, NOT in
   this run (one focused batch per run).
2. Changelog read by the head today from the official GitHub release
   yaml/pyyaml 6.0.5 (published 2026-12-15):
   - Addresses merge-key regressions introduced in 6.0.4, with an
     expanded test suite.
   - Limits base-60 integer parsing via
     `SafeConstructor._max_base60_places` (default 1000) —
     CVE-2026-142207, a CPU-exhaustion DoS in
     SafeConstructor.construct_yaml_int() present through 6.0.4.
   No breaking changes listed.
3. brutedash's PyYAML surface (grep-verified today): `yaml.safe_load`
   only — netmon/config.py (config.yaml parsing, the CVE's exact
   SafeConstructor path), netmon/selfscan.py, netmon/templates.py.
   No UnsafeLoader, no yaml.load without a Loader.
4. brutedash runtime is Python 3.12 (venv); 6.0.5 ships cp312 wheels.
5. The 3 open Warden findings are tier-0 environmental probes from
   2026-10-04 (service inactive / dashboard unreachable / heartbeat
   down on this dev VM); no code fix. Staged proposals are Tier 2 only
   (gunicorn major soak already superseded by the shipped 27.0.1 pin;
   ipintel HTTPS his call) — untouched.
6. Standing process: full unit suite (1,223 tests at HEAD) must pass
   with 6.0.5 installed in the venv before commit; dashboard smoke
   boot + release gate also required. Prior identical dep bumps
   (incl. PyYAML 6.0.3 -> 6.0.4 on 2026-11-21) shipped under this
   same process with council APPLY quorum and green suite.

## Risk score (pre-filled, per standing rule 2026-12-03)
Staying on 6.0.4: known CVE-2026-142207 DoS in the exact loader
brutedash uses for its config file, plus the 6.0.4 merge-key
regressions. Bumping: patch release, same-day, narrow diff (two
fixes), full suite + smoke + release gate before commit. Risk of
bump: LOW. Risk of not bumping: MODERATE.

## Files that would be touched
requirements.txt only (plus DEVLOG/ledger bookkeeping after push).

## Test plan
Install 6.0.5 in venv, import-verify version and safe_load, full
unittest suite green, dashboard smoke boot /api/stats 200,
staged-diff secret scan clean, release gate PASS.

## Question

APPLY the PyYAML 6.0.4 -> 6.0.5 pin bump as today's Tier 1 batch,
ADAPT it, or REJECT it?
