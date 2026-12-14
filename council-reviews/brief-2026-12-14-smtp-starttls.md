# Council review brief — SMTP STARTTLS certificate verification (2026-12-14)

For: brutedash (Project Orion) daily build, Warden phase 4. Tier 1 code change.

## Verified facts (evidence pack, checked against source today)
- `netmon/notify.py:269-270`: alert email sends via `smtplib.SMTP(host, port, timeout=30)` then `smtp.starttls()` with NO ssl context argument.
- `netmon/weekly.py:336-337`: weekly report fallback sends via `smtplib.SMTP(host, port, timeout=20)` then `s.starttls()` with NO ssl context argument.
- Python stdlib fact: `smtplib.SMTP.starttls()` called without a context uses `ssl._create_stdlib_context()`, which sets CERT_NONE and does not check the hostname — the TLS connection is encrypted but the server's certificate is never verified, so a man-in-the-middle with any self-signed cert can intercept the SMTP login credentials (NETMON_SMTP_USER/PASS) and alert contents.
- These are the only two `starttls()` call sites in the codebase (grep-verified). `netmon/escalate.py` and `netmon/reporting.py` send through `notify._send`, so fixing notify covers them.
- No other SMTP/TLS code paths exist in netmon/.

## Proposed change
1. In both files: `import ssl` and pass `context=ssl.create_default_context()` to `starttls()` — full certificate + hostname verification using the system CA store.
2. Failure behaviour is unchanged in shape: a bad/unverifiable cert now raises inside the existing send paths — notify's worker already catches send failures and fires the existing SMTP-failure self-alert; weekly's `email_report` already catches all exceptions and returns False. No new fallback, no insecure retry.
3. New tests pin that both call sites pass a verifying context (check_hostname True, verify_mode CERT_REQUIRED) by faking the SMTP class.

## Verdict wanted
Exactly one of APPLY / ADAPT / REJECT as the first word, then at most 120 words of reasoning. No flattery, no hedging. If ADAPT, state the exact adaptation.
