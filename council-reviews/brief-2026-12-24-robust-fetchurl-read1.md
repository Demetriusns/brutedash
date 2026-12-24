# Council brief 2026-12-24 — robustness: threatintel._fetch_url read1 drip-feed fix

- **Objective:** prevent `netmon/threatintel.py::_fetch_url` from blocking past its existing total deadline (FETCH_DEADLINE_S=60) when a feed host drip-feeds bytes slowly in chunks smaller than 65536.
- **Decision criteria:** deadline actually fires mid-drip (test: patched 0.5s deadline raises in <5s); normal and multi-chunk feed bodies reassemble byte-identical; size cap (MAX_FEED_BYTES) still raises; failure path unchanged (raise, caller keeps old feed rows); full test suite green; no new dependencies.

## Evidence pack (verified facts only, checked 2026-12-24 against HEAD 87fc43a)

- `_fetch_url` (netmon/threatintel.py) downloads the three threat feeds (URLhaus hostfile, Emerging Threats compromised-ips, CISA KEV JSON). It enforces a host allowlist (checked before and after redirects), MAX_FEED_BYTES=5,000,000, urlopen timeout FETCH_TIMEOUT_S=30 (per-socket-operation), and a total wall-clock deadline FETCH_DEADLINE_S=60 added 2026-12-20.
- The body loop still calls `resp.read(65536)`. http.client `read(n)` blocks until n bytes arrive or EOF, so the deadline check between loop iterations cannot fire while a single read is accumulating a slow drip: a host sending 1 byte every <30s satisfies every per-socket timeout while one read(65536) call blocks effectively unbounded. This is the exact shape fixed 2026-12-23 in ipintel._fetch and in this same file's _abuseipdb_check; the 2026-12-23 DEVLOG entry explicitly left _fetch_url for a future run.
- Proposed fix, mirroring _abuseipdb_check in the same file (lines ~427-444): capture `read1 = getattr(resp, "read1", None)`; loop with the deadline check at the top; read via read1(65536) when available (one raw socket read per call; only an empty return is EOF); fall back to plain read for response objects without read1, treating a short read as EOF. Size-cap check and error messages unchanged.
- Failure path is unchanged by construction: a deadline breach raises ValueError("feed download exceeded total deadline") — the same exception the current deadline check raises — and refresh_feeds already catches all exceptions per feed, keeps the old rows, and records the error string.
- Existing tests use fake responses that define only `read` (tests/test_threatintel.py FetchGuardTests; tests/test_council_20261220_review.py FeedDeadlineTests, whose fake returns 1024 bytes forever against a mocked monotonic clock) — the read-fallback branch keeps both working.
- New tests planned (tests/test_council_20261224.py, all HTTP mocked): (1) read1 drip (0.2s/byte) with FETCH_DEADLINE_S patched to 0.5 raises ValueError in <5s; (2) multi-chunk body served only via read1 reassembles exactly and decodes; (3) response without read1: plain-read body reassembles, short final read ends the loop; (4) oversize body via read1 still raises the size-cap ValueError.

## Verdict wanted

One exact verdict per seat: APPLY / ADAPT / REJECT, first token, ≤120 words, no flattery, no hedging. Judge only whether this one focused fix should ship as described.
