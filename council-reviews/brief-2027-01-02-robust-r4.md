# Council brief — ROB-R4: lan_subnet() still mispicks a VPN address (2027-01-02)

For: brutedash daily build council, single pass. Verdict wanted: exactly one of APPLY / ADAPT / REJECT as first token. Word cap 120. No flattery, no hedging.

- Objective: stop capture.lan_subnet() from picking a VPN/tunnel address over the real LAN in whole-network mode.
- Decision criteria: the pick must use a real routing signal, not address ordering; deterministic; no new dependencies; NETMON_LAN_SUBNET override unchanged; returns None when no LAN address exists.
- Context: brutedash Warden phase 4 daily build; Tier 1 code change in netmon/capture.py only; finding ROB-R4 (Medium) from the 2026-12-27 weekly robustness verdict; all other ROB-R items from that verdict are already shipped.

## Verified facts (head-checked at HEAD a173acf)
- Weekly robustness verdict 2026-12-27, ROB-R4 (Medium): "capture.lan_subnet() still mispicks a VPN — any RFC1918 address, smallest wins (capture.py:120-145)."
- The 2026-12-22 fix (b46a025) already restricts candidates to RFC1918 (10/8, 172.16/12, 192.168/16), picks the numerically smallest deterministically, and returns None when no RFC1918 address exists. That killed the CGNAT/link-local mispick but not this one: a common VPN tunnel address is itself RFC1918 (e.g. OpenVPN 10.8.0.2), and 10.8.0.2 < 192.168.1.50, so the VPN /24 still wins over the real LAN.
- get_local_ips() (capture.py) already learns the machine's primary IPv4 — the source address of a UDP connect to 8.8.8.8, i.e. the OS default-route pick — but it merges that address into an unordered set, so lan_subnet() cannot tell which candidate is the primary one.
- lan_subnet()'s only caller is the Aggregator in whole-network mode, which guards `self.lan is not None`; a wrong /24 misclassifies which devices count as LAN devices for every detection rule.

## Proposed fix (Tier 1, capture.py only)
- New helper `_primary_ipv4()`: the same UDP-connect probe get_local_ips() already performs, factored out so both use it; returns the primary IPv4 string or None. No traffic is sent (UDP connect only), same as today.
- lan_subnet(): collect RFC1918 candidates as today. If the primary address is itself an RFC1918 candidate, its /24 wins — the OS default route is the strongest stdlib-only signal of which interface is the real LAN. Otherwise fall back to today's deterministic smallest-RFC1918 pick; still None when no candidate exists.
- Honest limit, stated in the code comment: under a full-tunnel VPN that owns the default route, the primary IS the tunnel address and stdlib socket APIs cannot distinguish it; NETMON_LAN_SUBNET remains the documented escape hatch for that case.
- Existing 2026-12-22 tests keep passing (their mocked candidate sets do not contain this machine's primary address, so the fallback path is exercised); new tests mock _primary_ipv4() explicitly: primary RFC1918 beats a smaller VPN candidate; primary non-RFC1918/absent falls back to smallest; primary is the only candidate.

## Question
APPLY this fix + tests as described, ADAPT (say how), or REJECT?
