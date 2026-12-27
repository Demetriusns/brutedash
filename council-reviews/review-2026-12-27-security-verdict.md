# Security verdict — weekly council 2026-12-27 (HEAD d0ef784)

No Critical, no new High.

- HIGH-1 STILL PRESENT (known deferred): prompt injection via LAN-poisoned alert text into every LLM sink — ai_assist.py:89-98,146-157 (triage), 247-285,494-520 (QA with tool calls), explainer.py:29-34,317-335 (summary). Validators are shape-only; tool execution itself is gated (tools.py schema/scope, no shell). Stays open, not "accepted".
- M-1: LAN mode sends password + session cookie in cleartext; cookie not Secure (dashboard.py:37-46, run.py:272-285).
- M-2: CSP script-src 'unsafe-inline' (dashboard.py:59-68) — no live XSS found (esc() verified on render paths), but no defence-in-depth.
- L-1: esc() in a JS-string context, dashboard.py:1527 onclick unmuteRule — kind is from the static catalog today, pattern unsafe to copy.
- L-2: network metadata to OpenAI with no redaction/disclosure (explainer.py:317-335, ai_assist.py:59-82).
- L-3: legacy app.py demo unauthenticated; bounded by loopback-only default bind.

Verified clean: SQL parameterized; no shell=True/os.system/eval; all mutating routes @_owner_required; login compare_digest + rate limit; non-loopback bind refused without password; secrets env-only; config/DB files self-heal 0600; SSRF allowlists in threatintel/ipintel; yaml.safe_load only; ingest XML rejects ENTITY declarations.
