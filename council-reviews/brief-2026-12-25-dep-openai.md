# Council review brief — 2026-12-25 — dep: openai 3.74.1 → 3.76.1

For: Warden daily build, brutedash (Tier 1 dependency patch/minor bump).
Verdicts wanted: exactly APPLY / ADAPT / REJECT as first word. Word cap 120. No flattery, no hedging.

Evidence pack (verified 2026-12-25):
- Current pin in requirements.txt: openai==3.74.1. pip index versions today: latest is 3.76.1. All other pins already at latest: Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, PyYAML 6.0.5, gunicorn 27.0.1.
- Changelog from official 3.76.1 sdist CHANGELOG.md (openai/openai-python): 3.75.0 (2026-12-22) Features — model family/cost filters, image edits by saved request ID, embeddings billing-pause sharing, examples, and a deadline for server-directed 429 retries; Bug Fixes mostly embeddings/examples/Pydantic tagged unions, no BREAKING CHANGES. 3.76.0 (2026-12-23) Feature only — show which project rate limits inherit org defaults. 3.76.1 (2026-12-23) Bug Fix only — remove source fields from project rate limits. No BREAKING CHANGES in any of the three releases.
- brutedash usage surface (grep-verified today): only `OpenAI(client constructor, timeout=30)` + `chat.completions.create(...)` in netmon/ai_assist.py, netmon/explainer.py, app.py. Optional dependency with rule-based fallback in try/except. Rate-limit, image-edit, embeddings, and Responses areas changed are never used. The 429-retry deadline in 3.75.0 does not change the chat.completions.create signature.
- Risk score: CVSS n/a (dependency hygiene); internal risk LOW — minor+patch, features/bugfixes only, no breaking changes, full test suite + dashboard smoke + release gate will run before push, same gate as identical bumps shipped 2026-12-15 through 2026-12-19 and noted as next candidate 2026-12-24.
- Proposal: one-line pin change openai==3.74.1 → openai==3.76.1 in requirements.txt, install in venv, import-verify, run full suite and smoke before commit.

Question: APPLY this bump as proposed, ADAPT (state change), or REJECT?
