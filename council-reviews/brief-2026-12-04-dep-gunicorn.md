# Council review brief — 2026-12-04 — gunicorn major bump 23.0.0 -> 27.0.1

For: AI council judge seats (research, repair, innovation, engineering). Exact verdict wanted: APPLY / ADAPT / REJECT as first token. Word cap 120. No flattery, no hedging.

## Verified facts only
- brutedash requirements.txt pins gunicorn==23.0.0, used only by render.yaml start command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4` (default sync worker, no custom worker class, no eventlet).
- PyPI latest verified live 2026-12-04 via pip index: gunicorn 27.0.1. All other pins are at latest: Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, openai 3.63.0, PyYAML 6.0.4.
- Owner (Demetrius) approved this major for implementation on 2026-12-03, lifting the Tier 2 proposal-only gate, conditional on the proposal test plan + soak note.
- Upstream 24-27: only breaking change on record is eventlet worker removal in 26.0.0 (unused here); security gains include RFC 9112 request-target validation and request-smuggling hardening.
- Test plan executed 2026-12-04 BEFORE this brief: throwaway venv installed gunicorn==27.0.1 clean; booted `gunicorn app:app --bind 127.0.0.1:5098` on a scratch git-archive copy; GET / returned HTTP 200; startup log clean, sync worker; control socket listened at <appdir>/.gunicorn/gunicorn.ctl with no error (app dir writable; Render disk is writable). `--no-control-socket` flag exists in 27.0.1.
- Correction to the original proposal: app:app has no /api/stats route (routes are /, /history, /brief); /api/stats belongs to the separate netmon dashboard, which is smoke-tested separately via netmon.run --dashboard-only in the standard build gate.
- Proposed change: one line in requirements.txt, gunicorn==23.0.0 -> gunicorn==27.0.1, plus a comment noting the control socket. No code, no render.yaml change. Full test suite + dashboard smoke + release gate must pass before push, per standing build rules.

## Question
Ship this one-line pin bump today under the standing gate (full suite green, smoke 200, secret scan clean)?
