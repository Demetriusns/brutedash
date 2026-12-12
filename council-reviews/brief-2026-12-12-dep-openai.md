# Council review — brutedash daily build 2026-12-12, dep openai 3.68.0 (Tier 1)

- Objective: bump the openai pin in requirements.txt from 3.66.0 to 3.68.0 (current latest, verified live today) as today's Tier 1 dependency batch; no production code changes.
- Decision criteria: official changelog for 3.67.0 and 3.68.0 shows no breaking changes; nothing in either release touches brutedash's only openai surface (client constructor + chat.completions.create); full test suite, dashboard smoke boot, credential scan, and release gate all pass before commit.
- Risk score: 2/10 LOW (pre-filled per standing rule; additive API features only, try/except rule-based fallbacks on every openai call site).

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Verified facts (head-checked today, 2026-12-12, at HEAD 1d09add)

1. Pick order: (1) 3 open Warden findings are tier-0 environmental
   probes from 2026-10-04 (service inactive, /api/stats unreachable,
   heartbeat down on this dev VM); no code fix. (2) Staged proposals
   are resolved records / Tier 2 only — untouched. (3) Dependencies:
   live PyPI check today — Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0,
   PyYAML 6.0.4, gunicorn 27.0.1 all at latest; openai latest is
   3.68.0 (pin is 3.66.0).
2. Changelog verified from the official 3.68.0 sdist CHANGELOG.md:
   3.67.0 (2026-12-11) features only — new models on Responses/Chat
   Completions, video reads, watermarking settings, Responses audio —
   plus chores; 3.68.0 (2026-12-12) one feature — agent session
   expiration. No BREAKING CHANGES section in either release.
3. brutedash uses only the OpenAI client constructor (timeout=30) +
   chat.completions.create, behind try/except rule-based fallbacks
   (app.py, netmon/explainer.py, netmon/ai_assist.py). The changed
   areas (Responses, agents, video, audio) are never used.
4. Standing gate for dep bumps: install the new version in the venv +
   import check + full suite (1,204 green at 2026-12-11) + dashboard
   smoke boot + staged-diff credential scan + release gate, all before
   commit.

## Files that would be touched
requirements.txt (one pin line only), plus DEVLOG/ledger bookkeeping
after push.

## Question
APPLY the openai 3.66.0 -> 3.68.0 pin bump as today's Tier 1 batch,
ADAPT it, or REJECT it?
