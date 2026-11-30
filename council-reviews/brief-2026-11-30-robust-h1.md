# Council review brief — 2026-11-30 — Robustness H1 (CLI --pcap pollutes production DB)

For: council seats (research, repair, innovation; security seat vacant).
Verdict wanted: exactly one of APPLY / ADAPT / REJECT as the first word,
then reasons. Word cap: 120 words. No flattery, no hedging.

## Verified facts (head-reproduced at HEAD 4fbaf12)

- `netmon/run.py` `--pcap` block (363-375): calls `capm.run_pcap(args.pcap)`,
  then `detm.run_all()` and `expl.summarize(save=True)` on the main thread
  with NO `isolated_db()` / `notifications_paused()` wrapper. The dashboard's
  own pcap path (`netmon/dashboard.py:4292`) has exactly that wrapper (B2).
- Head reproduction, scratch tree from `git archive HEAD`, 200-packet SYN
  scan pcap (203.0.113.7 -> 192.168.1.10, ports 20-219), CLI
  `python -m netmon.run --pcap scan.pcap`: the production DB
  (`netmon/netmon.db`) afterwards holds 200 flows, 2 alerts ("Possible port
  scan from 203.0.113.7", "New device joined"), 1 ARP observation, and
  `meta.last_flow_ts` stamped — so the dashboard's capture watermark reads
  fresh after a stale-file analysis. A foreign capture can also fire the
  notify hook and email real alerts (`_notify_hook` is only suppressed
  inside `notifications_paused()`).
- `netmon/capture.py` `flush()` (583) writes `last_flow_ts=now` on every
  flush, including pcap-mode aggregators. `run_pcap` (672) builds a plain
  `FlowAggregator()` with no pcap-mode flag; `FlowAggregator.__init__`
  (217) takes no arguments.

## Proposal (one focused batch)

1. `netmon/run.py` `--pcap` block: wrap the whole block in
   `dbm.isolated_db(scratch)` + `dbm.notifications_paused()`, mirroring
   `dashboard.py:4292` — scratch DB via `tempfile.NamedTemporaryFile`,
   deleted in a `finally`, `from . import db as dbm` added. `run_all()` and
   `summarize(save=True)` then write only to scratch and no email fires.
2. `netmon/capture.py`: `FlowAggregator.__init__(self, pcap_mode=False)`,
   `run_pcap` constructs `FlowAggregator(pcap_mode=True)`, and `flush()`
   skips the `set_meta("last_flow_ts", ...)` write when `self.pcap_mode` —
   so a pcap aggregator never stamps the live watermark even if called
   outside an isolation wrapper. Live capture path unchanged (`pcap_mode`
   defaults False; `run_live` constructs the aggregator itself).
3. Tests in a new `tests/test_cli_pcap_isolation.py`: (a) build a small
   scan pcap with scapy, run the CLI `--pcap` in a subprocess against a
   scratch tree, assert the production DB's flow/alert counts are unchanged
   and `last_flow_ts` is unset; (b) unit-level: `run_pcap` on a scratch
   file leaves `last_flow_ts` unset in the DB it used; (c) live-mode
   `FlowAggregator().flush()` still writes `last_flow_ts`.

## Question

APPLY this fix as written, ADAPT (say how), or REJECT?
