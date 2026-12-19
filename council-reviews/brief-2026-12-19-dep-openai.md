# Council review brief — 2026-12-19 — dep: openai 3.73.0 → 3.74.1

For: Warden daily build, brutedash (Tier 1 dependency patch/minor bump).
Verdicts wanted: exactly APPLY / ADAPT / REJECT as first word. Word cap 120. No flattery, no hedging.

Evidence pack (verified 2026-12-19):
- Current pin in requirements.txt: openai==3.73.0. pip index versions today: latest is 3.74.1. All other pins already at latest: Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, PyYAML 6.0.5, gunicorn 27.0.1.
- Changelog from official 3.74.1 sdist CHANGELOG.md (openai/openai-python): 3.74.0 (2026-12-18) Features only — Live speech eagerness/audio delegation/WebRTC video, Responses tool updates, examples. No Bug Fixes, no BREAKING CHANGES. 3.74.1 (2026-12-18) Performance Improvements only — streaming/Responses/Chat Completion parsing perf, no API changes, no BREAKING CHANGES.
- brutedash usage surface (grep-verified today): only `OpenAI(client constructor, timeout=30)` + `chat.completions.create(...)` in netmon/ai_assist.py, netmon/explainer.py, app.py. Optional dependency with rule-based fallback. Live/WebRTC/Responses areas changed are never used.
- Risk score: CVSS n/a (dependency hygiene); internal risk LOW — minor+patch, features/perf only, no breaking changes, full test suite + dashboard smoke + release gate will run before push, same gate as identical bumps shipped 2026-12-15 through 2026-12-18.
- Proposal: one-line pin change openai==3.73.0 → openai==3.74.1 in requirements.txt, install in venv, import-verify, run full suite and smoke before commit.

Question: APPLY this bump as proposed, ADAPT (state change), or REJECT?
