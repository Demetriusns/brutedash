# Robustness verdict — weekly council 2026-12-27 (HEAD d0ef784)

No Critical.

- ROB-7 (High, CONFIRMED): config.load_cached() keyed on mtime only (config.py:444-462); a timestamp-preserving replacement is served stale forever — incl. auth.owner_password, dashboard.port, capture.whole_network. Same bug class as ROB-6 (ingest XML), left unfixed here.
- ROB-R1 (High): late events at exactly the watermark timestamp are permanently skipped by all ingest rules (ingest.py:359,655,698,772,910; db.py:2935) — strict > on ts with second-granularity timestamps.
- ROB-R2 (High): watchdog.ping_once() is return-code-only (watchdog.py:86-97); Windows ping returns 0 for local-stack "Destination host unreachable" replies, so dead targets read as up and no outage opens.
- ROB-R3 (Medium): XML ingest stamps file "done" after a failed parse (ingest.py:1026-1041,439-457); a transient Windows sharing violation makes the loss unrecoverable.
- ROB-R4 (Medium): capture.lan_subnet() still mispicks a VPN — any RFC1918 address, smallest wins (capture.py:120-145).
- ROB-R5 (Medium): threatintel.reverse_dns() leaks its semaphore slot and raises if Thread.start() fails (threatintel.py:503-529); four failures permanently disable reverse DNS.
- ROB-R6 (Medium): final capture flush can be silently abandoned at shutdown (capture.py:735-739).
- ROB-R7 (Medium): restarted watchdog is never stopped on shutdown (run.py:432-438,544).
- ROB-R8 (Low): descending host-event reads have no id tiebreaker (db.py:2934).

Checked, no finding: pipeline ensure_capture/ensure_watchdog/safe_step, capture buffer caps and sniff backoff, ipintel chunked deadline/negative cache, threatintel _fetch_url/_abuseipdb_check deadline + read1 handling.
