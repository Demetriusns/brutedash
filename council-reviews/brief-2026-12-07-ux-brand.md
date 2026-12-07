# Council review brief — 2026-12-07 — UX brand: user-visible "netmon" -> "brutedash" + stale pill wording

- Objective: decide whether to ship a copy-only change renaming every user-visible "netmon" brand string in netmon/dashboard.py to "brutedash", plus the stale pill wording fix.
- Decision criteria: (1) no behaviour, route, auth, session, or DB change; (2) internal code (module paths, log/print prefixes, comments, docstrings) untouched; (3) tests fail pre-fix and pass post-fix; (4) plain-language gain for a non-technical home user.
- Risk score: 2/10 LOW (copy-only strings in served HTML/JS; no logic paths touched).

## Evidence pack (verified in source at HEAD a3c4982, 2026-12-07)

- Findings (pick order step 1): the 3 open Warden findings are tier-0 environmental probes from 2026-10-04 (service inactive, /api/stats unreachable, heartbeat down on this dev VM) — no code fix.
- Dependencies (step 3, checked first per the 2026-12-06 queue note): pip index verified live 2026-12-07 — Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, openai 3.65.0, PyYAML 6.0.4, gunicorn 27.0.1 are ALL already at their latest. No dep batch exists today.
- Staged work (step 2): the 2026-12-06 weekly council review staged "UX H1: dashboard still brands itself netmon — login, nav, stale-data banner" as a verified next candidate. It is the same defect as UX M1 in the 2026-11-29 UX verdict (stale banner says "Check that netmon is still running"; pill shows a bare "STALE").
- Verified user-visible "netmon" strings, all in netmon/dashboard.py only (grep-verified; no other served file carries the brand):
  - L412/415 LOGIN_HTML: title "netmon -- sign in", h1 "netmon sign in"
  - L433 _OWNER_ONLY_HTML: title "netmon -- owner only"
  - L673/679 INDEX_HTML: title "netmon -- your network, explained", nav brand link text "netmon"
  - L999 stale banner JS: "Check that netmon is still running."
  - L1030-ish status pill JS: "&#9679; STALE"
  - L2393/2405/2427 PCAP_HTML / PCAP_RESULT_HTML / PCAP_SLOWDOWN_HTML titles "netmon -- ..."
  - L2920/2924 playbook page: nav brand "netmon", title suffix "-- netmon playbook"
  - L3976 ASK_HTML: title "netmon -- ask your network"
- The product's user-facing name is brutedash everywhere else: README/PRODUCT, the loop-down banner in the same file already says "Restart brutedash so it can watch your network again."
- Proposed change (copy only):
  - Every title/brand/h1 above: "netmon" -> "brutedash" (e.g. "brutedash -- sign in", "brutedash sign in").
  - Stale banner: "No fresh data — the monitor may have stopped. Check that brutedash is still running." (the 2026-11-29 M1 prescribed wording, with the brand corrected).
  - Status pill: "&#9679; STALE" -> "&#9679; Not updating" (M1 prescribed wording).
  - NOT touched: the Python package name netmon/, imports, log/print prefixes ("netmon dashboard: ..."), comments/docstrings, the viewer_note config.yaml text (that is UX M6, a separate batch), any route/logic.
- Tests planned: new tests/test_ux_brand.py — served login/index/pcap/ask/playbook/owner-only pages carry "brutedash" titles/branding and no user-visible ">netmon"/"netmon --"/"netmon sign in" strings; dashboard source carries the new stale-banner and pill wording and not the old ones. Existing tests that assert old titles will be updated to the new strings if any exist (grep first).

## Verdict wanted

Exact verdict, one of: APPLY / ADAPT / REJECT, first token, then at most 80 words of reasoning. No flattery, no hedging.
