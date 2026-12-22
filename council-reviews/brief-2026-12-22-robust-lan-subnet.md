# Council review — brutedash daily build 2026-12-22, lan_subnet VPN/CGNAT pick (Tier 1)

- Objective: stop `netmon/capture.lan_subnet()` from deriving the whole-network LAN subnet from a VPN/tunnel, CGNAT, link-local, or public address, and make the pick deterministic.
- Decision criteria: verified reproduction today; NETMON_LAN_SUBNET override unchanged; a real RFC1918 LAN address always wins; when no RFC1918 address exists, return None (the Aggregator already guards `self.lan is not None`) instead of inventing a /24 around a non-LAN address; full suite + smoke + credential check + release gate pass before commit.
- Risk score: 2/10 LOW (pre-filled; address-classification only, no new network reach, no security boundary change — worst case is whole-network mode reporting no LAN subnet on a box with no RFC1918 address, where today it silently picks a wrong /24).

You are a judge seat for the brutedash daily build (Warden phase 4).
Deliver an exact verdict: APPLY, ADAPT (name the concrete change), or
REJECT (name the concrete breaking change or risk). One verdict for the
WHOLE batch. No flattery, no hedging. Word cap: 120 words.

## Verified facts (head-checked today, 2026-12-22, at HEAD 4aaec4a)

1. Pick order: (1) 3 open Warden findings are tier-0 environmental probes from 2026-10-04 (service inactive, /api/stats unreachable, heartbeat down on this dev VM); no code fix. (2) Staged proposals are resolved records / Tier 2 only — untouched. (3) Dependencies: live pip index check today — Flask 3.1.3, Werkzeug 3.1.9, scapy 2.8.0, openai 3.74.1, PyYAML 6.0.5, gunicorn 27.0.1 all at latest == pins; no patch/minor bump available. So this run uses pick (4): the deferred robustness "lan_subnet VPN pick" item from the council backlog named in the 2026-12-21 DEVLOG entry.
2. Current code (capture.py:102-124): `lan_subnet()` iterates `get_local_ips()` — a Python set — and returns the /24 of the FIRST non-loopback IPv4 it encounters. Set iteration order varies per process (hash randomization).
3. Reproduction (venv python, today, get_local_ips mocked to {127.0.0.1, 192.168.1.50, 100.75.100.96}): across PYTHONHASHSEED 0-7 the function returned the Tailscale CGNAT network 100.75.100.0/24 in 5 of 8 processes and the real LAN 192.168.1.0/24 in 3. With only {127.0.0.1, 100.75.100.96, 169.254.9.9} present it returned the link-local 169.254.9.0/24.
4. Impact: in whole-network mode the Aggregator uses this network to classify other devices' traffic as LAN traffic (capture.py:258-263, guarded by `self.lan is not None`). A VPN/CGNAT /24 means real LAN devices are misclassified and tunnel peers are treated as LAN devices — nondeterministically, per process start.
5. Proposed change: collect valid IPv4 candidates, keep only addresses inside the explicit RFC1918 networks 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, sort them numerically, and return the /24 of the lowest. If none qualify, return None. The env override path is tried first, exactly as today. Loopback handling unchanged (not in any RFC1918 network).
6. Tests: new file tests/test_council_20261222.py — RFC1918 wins over CGNAT regardless of set contents; deterministic across candidate orders; CGNAT/link-local/public-only sets return None; override still wins; multiple RFC1918 candidates pick the numerically lowest. Baseline: 1,236 tests green at HEAD (2026-12-21 run).

## Files that would be touched
netmon/capture.py (lan_subnet only), tests/test_council_20261222.py (new), plus DEVLOG/ledger bookkeeping after push.

## Question
APPLY this lan_subnet fix as today's Tier 1 batch, ADAPT it, or REJECT it?
