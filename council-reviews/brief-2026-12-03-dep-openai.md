# Council review — brutedash daily build 2026-12-03, dep openai 3.63.0 (Tier 1)

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Objective
Apply pick-order step (3): dependency patch/minor update — bump the
openai pin in requirements.txt from 3.60.0 to 3.63.0 (the current
latest, verified live today). Nothing else in production code changes.

## Verified facts (head-checked today, 2026-12-03, at HEAD eae9e0c)

1. Pick order: (1) 3 open Warden findings are tier-0 environmental
   probes from 2026-10-04; no code fix. (2) Staged proposals are Tier 2
   only (gunicorn 23->27.0.1 major, ipintel HTTPS) — untouched.
   (3) Dependencies: live PyPI check today — Flask 3.1.3, Werkzeug
   3.1.9, scapy 2.8.0, PyYAML 6.0.4 all at latest; openai latest is
   3.63.0 (pin is 3.60.0); only gunicorn has another newer version
   (major, already staged Tier 2). The 2026-12-02 run explicitly
   queued this openai bump as today's dep batch.
2. Changelog verified from the official 3.63.0 sdist CHANGELOG.md,
   3.60.0 -> 3.63.0: 3.61.0 deprecates Evals and saved prompt
   references, fixes WebSocket base-URL handling; 3.62.0 adds health
   alert rules; 3.62.2 fixes websockets-17 support in the realtime
   extra; 3.63.0 adds monthly spend limits on project API keys. No
   breaking changes; nothing touches chat completions.
3. brutedash uses only the OpenAI client constructor (timeout=30) +
   chat.completions.create, behind try/except rule-based fallbacks
   (app.py brief writer, netmon/explainer.py, netmon/ai_assist.py).
   The changed areas (Evals, saved prompts, realtime/WebSocket,
   project-key spend limits, health alerts) are never used.
4. Standing gate for dep bumps (precedent 2026-10-31 through
   2026-12-02): official changelog check + install the new version in
   the venv + full suite + dashboard smoke boot + staged-diff scan +
   release gate, all before commit. Suite at HEAD: 1,163 tests, green
   at the 2026-12-02 run.

## Files that would be touched
requirements.txt (one pin line only), plus DEVLOG/ledger bookkeeping
after push.

## Question
APPLY the openai 3.60.0 -> 3.63.0 pin bump as today's Tier 1 batch,
ADAPT it, or REJECT it?
