# Council review brief — ipintel provider switch: ip-api.com (HTTP) → ipapi.co (HTTPS)

For: brutedash daily build, 2026-12-03. Tier 1 code change.
Owner decision already made: Demetrius approved Option B on 2026-12-03
(switch provider to ipapi.co, free HTTPS). This review judges the
implementation approach, not the choice of provider.

## Evidence pack (verified facts only)

- `ipintel.py` fetches `http://ip-api.com/json/{ip}?fields=status,country,org,proxy,hosting,query`
  over plaintext HTTP. An on-path attacker can spoof the JSON (it flows
  into brief prompt text) and can see which IPs are being investigated.
- ip-api's free endpoint refuses HTTPS (verified live 2026-10-20:
  "SSL unavailable for this endpoint, order a key"). A scheme-only swap
  would silently kill enrichment.
- ipapi.co `https://ipapi.co/<ip>/json/` works free over HTTPS
  (verified live 2026-10-20). Schema differs: country is
  `country_name`; `org` exists; there are NO `proxy`/`hosting` flags.
  Error replies carry `{"error": true, "reason": ...}`; free-tier rate
  limits apply (HTTP 429 raises in urllib).
- Existing mitigations stay unchanged: 64KB response cap (read cap+1,
  drop over-cap), 5s timeout, intel is context-only in prompts, brief
  output shape validated by app.py `_validate_brief`. Failure contract:
  any fetch/parse failure returns {} and the brief is written without
  enrichment. Results cached 24h in SQLite; failures negative-cached
  10 minutes.
- Consumers: app.py and eval_briefs.py call `lookup_ip()` and render
  via `describe()`, which reads flags with `intel.get("hosting")` /
  `intel.get("proxy")` — absent keys are already safe (falsy, no flag
  text appended).
- Proposed implementation: change API_URL to ipapi.co; `_fetch` maps
  `country_name`→country, `org`→org (both default "unknown"), treats
  `error: true` as failure ({}), and returns NO proxy/hosting keys
  (values unknown — never invented as False). Cache stores NULL for
  proxy/hosting on new rows; the read path adds those keys only when
  the stored value is not NULL, so pre-switch cached rows keep their
  real ip-api flags until their 24h TTL expires. DB schema unchanged.
- Tests: existing mocked-urlopen tests updated to the ipapi.co schema;
  new tests for the error payload, the no-flags mapping, and
  describe() output without flags. Full suite baseline: 1,163 green.

## Verdict wanted

One verdict per seat: APPLY (approach is sound, ship as proposed),
ADAPT (ship with a named change), or REJECT (do not ship; say why).
Word cap: 120 words per seat. No flattery, no hedging. Name the single
biggest risk you see, if any.
