# Council review — brutedash daily build 2026-12-16, dependency batch (Tier 1)

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Objective
Apply dependency step (3) of the daily pick order: openai minor bump.
No other changes.

## Decision criteria
- No breaking change in 3.69.0–3.71.0 touching chat completions, brutedash's only openai surface.
- Full unit suite passes with 3.71.0 installed (0 new failures vs the 1,223 green at HEAD).
- Dashboard smoke boot returns HTTP 200 on /api/stats.
- Staged-diff secret scan clean; release gate PASS.
- Diff is requirements.txt pin only; rollback is a one-line revert.

## Proposed change (Tier 1: dependency minor bump)

`requirements.txt`: `openai==3.68.0` -> `openai==3.71.0`. No code changes.

## Verified facts (head-checked today, 2026-12-16, at HEAD 40bacc6)

1. Live PyPI check today (`pip index versions`): openai latest is
   3.71.0; pinned 3.68.0. All other pins at latest: Flask 3.1.3,
   Werkzeug 3.1.9, scapy 2.8.0, PyYAML 6.0.5, gunicorn 27.0.1.
   The 2026-12-15 run noted openai 3.69.1 available and held it as a
   separate minor batch; this is that batch, now at latest 3.71.0.
2. Changelog read by the head today from the official 3.71.0 sdist
   CHANGELOG.md:
   - 3.69.0 (2026-12-12): one feature — expose retry waits and call
     summaries. 3.69.1 (2026-12-14): docs/chores only.
   - 3.70.0 (2026-12-16): features only (agent-session budget warning,
     new Responses model, session fleet filter, web-search image
     results, video prompt-cache breakpoints) + chores/docs.
   - 3.71.0 (2026-12-16): one feature (manage organization webhook
     endpoints), one documentation bug fix, one chore.
   No breaking changes listed in any of 3.69.0–3.71.0.
3. brutedash's openai surface (grep-verified today): the `OpenAI`
   constructor and `client.chat.completions.create` only, in app.py,
   netmon/explainer.py, netmon/ai_assist.py — all inside try/except
   with rule-based fallbacks; the package is an optional dependency.
   None of the 3.69–3.71 changes touch chat completions.
4. The 3 open Warden findings are tier-0 environmental probes from
   2026-10-04 (service inactive / dashboard unreachable / heartbeat
   down on this dev VM); no code fix. Staged proposals are resolved
   records / Tier 2 only — untouched.
5. Standing process: full unit suite (1,223 tests at HEAD) must pass
   with 3.71.0 installed in the venv before commit; dashboard smoke
   boot + release gate also required. Prior identical dep bumps
   (openai 3.66.0 -> 3.68.0 on 2026-12-12) shipped under this same
   process with council APPLY quorum and green suite.

## Risk score (pre-filled, per standing rule 2026-12-03)
Bumping: minor releases, features/docs only, no breaking changes,
brutedash's surface untouched, full suite + smoke + release gate
before commit. Risk of bump: LOW (2/10). Risk of not bumping: LOW —
no security fix in the range; the cost is drift only.

## Files that would be touched
requirements.txt only (plus DEVLOG/ledger bookkeeping after push).

## Test plan
Install 3.71.0 in venv, import-verify version + constructor +
chat.completions.create surface, full unittest suite green,
dashboard smoke boot /api/stats 200, staged-diff secret scan clean,
release gate PASS.

## Question

APPLY the openai 3.68.0 -> 3.71.0 pin bump as today's Tier 1 batch,
ADAPT it, or REJECT it?
