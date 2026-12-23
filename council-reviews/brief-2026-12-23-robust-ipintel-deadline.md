# Council brief — 2026-12-23 — robustness: total deadline for ipintel._fetch (drip-feed hang)

For: brutedash daily build (Warden phase 4), Tier 1 code change.
Verdicts wanted: exactly APPLY / ADAPT / REJECT as first token. Word cap 120. No flattery, no hedging.

Verified facts (head, today):
- ipintel.py _fetch(): urllib.request.urlopen(req, timeout=5), then a single
  resp.read(MAX_RESPONSE_BYTES + 1) (64 KiB cap). The 5s timeout is
  per-socket-operation, not total.
- Reproduced live today with a local drip server (1 byte every 0.3s, valid
  HTTP 200 headers): _fetch was still blocked after 9.0s — a hostile or
  broken endpoint can stall a brief indefinitely, one stall per uncached IP.
- Precedent in this codebase: netmon/threatintel.py _fetch_url got exactly
  this fix on 2026-12-20 (robustness H2) — chunked reads with a total
  wall-clock deadline (FETCH_DEADLINE_S), raising past it; callers keep old
  data / return {}.
- lookup_ip() already catches every _fetch exception and negative-caches
  for 10 minutes, so raising on deadline costs nothing legitimate; a legit
  ipapi.co reply is a few hundred bytes.
- Same shape exists in threatintel._abuseipdb_check (timeout=15, single
  read(65536)) — question includes whether to include it in this batch.

Proposal:
1. ipintel._fetch: read in 16 KiB chunks up to the existing 64 KiB+1 cap,
   checking time.monotonic() against a new FETCH_DEADLINE_S = 10 (2x the
   per-op timeout) before each read; raise ValueError past the deadline
   (lookup_ip's existing failure path negative-caches it).
2. Include threatintel._abuseipdb_check the same way (deadline 30 = 2x its
   15s timeout, chunked reads, existing 64 KiB cap; failure already
   returns None).
3. Tests: drip-feed fake response exceeding deadline raises/returns
   failure fast; normal small JSON still parses; over-cap still dropped.

Question: APPLY this batch as proposed, ADAPT (state the change), or REJECT?
