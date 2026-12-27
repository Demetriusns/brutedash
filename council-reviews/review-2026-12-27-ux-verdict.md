# Plain-language UX verdict — weekly council 2026-12-27 (HEAD d0ef784)

No Critical.

- H1: Settings are a dead end — core actions require editing config.yaml (dashboard.py:900,904,1822,2003-2009,2119,2157,2219,2235,3983). No in-page control or path given.
- H2: Nav/section titles are analyst jargon (Attack surface, Threat intel, Amass, Nuclei) with explanations too late or absent (dashboard.py:691,729,733,737,746,756,809-810).
- H3: Reports section assumes insurer/analyst vocabulary — MITRE, compliance, forensic rewind, .pcap/Wireshark unexplained (dashboard.py:833-844,1708-1723).
- M1: Alert cards render raw status words ([new]/[acknowledged]) inconsistent with the filter's New/Seen/Dismissed, and append raw lead.detail (dashboard.py:~1096,713-716).
- M2: KPI/Summary units undefined — packets per tick, window (dashboard.py:~1132-1146; explainer.py:266-275).
- M3: Device list states unexplained — "probation watch", encrypted DNS badge, Isolate button (dashboard.py:~1255-1273).
- M4: Threat-intel results dump specialist identifiers (ASN, AbuseIPDB score, reverse lookup) before the plain verdict (dashboard.py:~1445-1465).
- M5: Nuclei findings show raw template_id/CVE numbers (dashboard.py:~2140).
- L1-L3: pcap results title reverts to jargon; app.py brief page is a <pre> wall; app.py bare machine errors ("Invalid IP"); retention/self-check tables expose internal nouns (dashboard.py:915-919,1625,1635).

Passing the bar (do not regress): unified severity words, Meaning/Is-this-normal/What-to-do alert structure, Port Guide, isolate/release confirm dialogs, /pcap upload page plain title.
