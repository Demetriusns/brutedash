# Council review brief — 2026-12-05 — dep openai 3.63.0 -> 3.65.0

For: council seats (research, repair, innovation, engineering; security and attack seats vacant).
Verdict wanted: exactly one of APPLY / ADAPT / REJECT as the first word,
then reasons. Word cap: 120 words. No flattery, no hedging.

## Risk score (pre-filled, per standing rule 2026-12-03)

- Internal risk score: 2 / 10 (LOW). Basis: no CVE/GHSA is fixed or
  introduced by either release (no security section in either changelog);
  the single flagged breaking change does not intersect brutedash's usage
  surface (evidence below); the dependency is optional with a rule-based
  fallback, so even a total SDK failure degrades summaries, never the
  monitor. Residual risk is ordinary minor-bump regression risk, gated by
  the full test suite + dashboard smoke before push.

## Verified facts (head-verified at HEAD 4260b9d, 2026-12-05)

- `pip index versions openai` run live today: LATEST 3.65.0, pin and
  INSTALLED 3.63.0. Every other pin is already at its latest (Flask
  3.1.3, Werkzeug 3.1.9, scapy 2.8.0, PyYAML 6.0.4, gunicorn 27.0.1 —
  each checked individually today).
- Changelog read from the official 3.65.0 sdist CHANGELOG.md
  (openai/openai-python), downloaded today:
  - 3.65.0 (2026-12-05): Features only — group Completions usage and
    costs by completion window (#4376). That is the admin/usage API
    surface, not chat completions.
  - 3.64.0 (2026-12-05): one BREAKING CHANGE, scoped to the new external
    storage providers feature — type checkers can flag direct
    `provider.region` access, and at runtime reading it on a custom
    endpoint raises AttributeError (#4374). Other items: beta agents
    memory/history, organization costs fields, project API key status
    filters, custom HTTPS storage providers; one streaming bug fix
    (omit payloads from invalid delta errors, #4375); one chore.
- Brutedash's whole openai usage surface, grep-verified today across
  netmon/ and app.py: `OpenAI(api_key=..., timeout=30)` plus
  `chat.completions.create(...)` in netmon/ai_assist.py,
  netmon/explainer.py, app.py. No `provider.region`, no storage
  providers, no beta agents, no organization/costs APIs, no project
  API keys, no streaming. The SDK is optional: imports sit in
  try/except and rule-based fallbacks cover its absence.

## Proposal (one focused batch)

1. `requirements.txt`: pin openai 3.63.0 -> 3.65.0. One line, nothing else.
2. Install the new pin in the repo venv; import-verify
   (`openai.__version__` = 3.65.0, client constructs offline,
   chat.completions.create present).
3. Standing gate before push: full unittest suite green, dashboard
   smoke boot (/api/stats 200), staged-diff secret scan clean,
   release gate PASS.

## Question

APPLY this bump as written, ADAPT (say how), or REJECT?
