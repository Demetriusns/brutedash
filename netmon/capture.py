"""netmon/capture.py -- packets -> flow metadata (never packet contents).

Two input modes:
  live:  sniff this machine's interface with scapy (needs root: sudo)
  file:  read a .pcap (e.g. exported from Wireshark) -- great for testing
         and for "explain this capture" analysis.

Packets are rolled up into flows keyed by the 5-tuple
(src_ip, dst_ip, src_port, dst_port, proto) and flushed to SQLite every
FLUSH_INTERVAL seconds as (packets, bytes) counts per bucket.

Port-scan tracking happens inline: every TCP SYN is fed to a ScanTracker
with a sliding window; a burst of SYNs to many distinct ports from one
source raises an alert.

Whole-network mode: set NETMON_WHOLE_NETWORK=1 when this machine is
relaying the LAN (e.g. via bettercap ARP spoofing, see netmon/wifimon.cap).
Traffic between other LAN devices and the internet is then classified as
outbound/inbound instead of local, so every detection rule analyzes every
device -- not just this machine. NETMON_LAN_SUBNET overrides the detected
LAN subnet (default: the /24 containing this machine's primary IP).
"""
import ipaddress
import os
import socket
import sys
import threading
import time

from . import db as dbm

try:
    from scapy.all import sniff, PcapReader, IP, IPv6, TCP, UDP, \
        DNS, Ether
    HAVE_SCAPY = True
except ImportError:  # dashboard-only mode can run without scapy
    HAVE_SCAPY = False

try:
    from scapy.all import DHCP, BOOTP  # DHCP hostname (option 12)
    HAVE_DHCP = True
except ImportError:
    HAVE_DHCP = False

FLUSH_INTERVAL = 15      # seconds between DB flushes
FINAL_FLUSH_GRACE = 30   # extra seconds run_live waits for the final
                         # flush before logging its abandonment (ROB-R6)
SCAN_WINDOW = 120        # seconds of SYN history kept per source
SCAN_PORT_THRESHOLD = 20  # distinct ports in window -> port scan alert
SCAN_COOLDOWN = 3600     # don't re-alert the same scanner for an hour
SNIFF_TIMEOUT = 5        # seconds per sniff() call in run_live's loop
SNIFF_BACKOFF_START = 5  # first retry delay after a sniff() failure
SNIFF_BACKOFF_MAX = 30   # cap for the sniff() retry backoff
# Memory bounds (council review 2026-10-25, robustness C1): the buffers
# below accumulate between 15s flushes / for the capture's lifetime, and
# an attacker controls their growth -- a port scan or spoofed-source
# flood mints distinct flow keys and scan sources at line rate. Every
# buffer gets a hard cap like the existing hostname_buf (1000) and
# ttl_map (2048) bounds; past a cap, NEW entries are dropped and counted
# (existing aggregates/history are never evicted mid-window, so
# detection on traffic already tracked is unaffected).
MAX_FLOWS = 100_000        # distinct 5-tuples buffered between flushes
MAX_DNS_BUF = 10_000       # DNS observations buffered between flushes
MAX_ARP_BUF = 10_000       # ARP observations buffered between flushes
SCAN_MAX_SOURCES = 10_000  # distinct SYN sources tracked at once


def _log(msg):
    """One stderr line (watchdog.py/pipeline.py pattern). Never raises."""
    try:
        print(f"netmon capture: {msg}", file=sys.stderr)
    except Exception:
        pass


def _primary_ipv4():
    """This machine's primary IPv4: the source address the OS picks
    for the default route (a UDP connect sends no traffic; it only
    asks the routing table). Returns None when no route exists or
    the probe fails -- callers must treat that as "unknown", never
    as an error."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # no traffic; just picks the route
            return s.getsockname()[0]
    except Exception:
        return None


def get_local_ips():
    """IP addresses belonging to this machine (used for direction)."""
    ips = {"127.0.0.1", "::1"}
    # Council review 2026-12-20 (robustness L2): the socket used to
    # leak when connect()/getsockname() raised -- close() sat after
    # them in the try. The context manager closes on every path
    # (the probe now lives in _primary_ipv4()).
    primary = _primary_ipv4()
    if primary:
        ips.add(primary)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = info[4][0]
            if "." in ip:  # IPv4 only for the dashboard's purposes
                ips.add(ip)
    except Exception:
        pass
    return ips


def whole_network_mode():
    """True when this machine relays the LAN (see module docstring)."""
    from . import config as cfgm
    return cfgm.whole_network_enabled()


# RFC1918 private networks -- the only ranges a home LAN can live in.
# Deliberately explicit (not ip.is_private, whose meaning shifts
# across Python versions for shared/reserved space).
_RFC1918_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def lan_subnet():
    """The LAN subnet for whole-network mode.

    NETMON_LAN_SUBNET overrides; otherwise the /24 containing this
    machine's primary IPv4 address. Returns an ipaddress network or
    None if it cannot be determined.
    """
    override = os.environ.get("NETMON_LAN_SUBNET", "").strip()
    if override:
        try:
            return ipaddress.ip_network(override, strict=False)
        except ValueError:
            pass
    # Council review 2026-12-22 (robustness, lan_subnet VPN pick):
    # get_local_ips() returns a set, so the old first-match loop picked
    # whichever address the process's hash order surfaced -- on a box
    # with a VPN/tunnel address (Tailscale CGNAT 100.64/10, reproduced
    # today: the tunnel /24 won in 5 of 8 hash seeds over the real LAN)
    # whole-network mode classified tunnel peers as LAN devices and
    # missed the real LAN, nondeterministically per process start.
    # Only RFC1918 addresses can be the LAN; sort numerically so the
    # pick is deterministic, and return None (Aggregator already
    # guards for it) when no LAN address exists instead of inventing
    # a /24 around a CGNAT, link-local, or public address.
    candidates = []
    for ip in get_local_ips():
        if "." not in ip:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(addr in net for net in _RFC1918_NETS):
            candidates.append(addr)
    if not candidates:
        return None
    # Council review 2027-01-02 (robustness ROB-R4): the 2026-12-22
    # pick above still loses to a VPN whose tunnel address is itself
    # RFC1918 and numerically smaller than the LAN (OpenVPN's
    # 10.8.0.2 beats 192.168.1.50) -- address ordering carries no
    # routing information. Prefer the primary address: the source
    # the OS itself chose for the default route is the strongest
    # stdlib-only signal of which interface is the real LAN. When
    # that pick disagrees with the smallest candidate, log it, so a
    # mispick is observable instead of silent. Honest limit: under
    # a full-tunnel VPN that owns the default route, the primary
    # IS the tunnel address and stdlib sockets cannot tell it apart
    # from a LAN -- NETMON_LAN_SUBNET is the escape hatch there.
    pick = min(candidates)
    primary = _primary_ipv4()
    if primary:
        try:
            primary_addr = ipaddress.ip_address(primary)
        except ValueError:
            primary_addr = None
        if primary_addr is not None and primary_addr in candidates:
            if primary_addr != pick and len(candidates) > 1:
                _log(f"lan_subnet: primary-route address {primary_addr} "
                     f"wins over smallest candidate {pick} "
                     f"(candidates: "
                     f"{', '.join(str(c) for c in sorted(candidates))}); "
                     f"set NETMON_LAN_SUBNET to override")
            pick = primary_addr
    return ipaddress.ip_network(f"{pick}/24", strict=False)


class ScanTracker:
    """Sliding-window SYN-port tracker. One instance per capture run."""

    def __init__(self):
        self.history = {}  # src_ip -> list of (ts, dst_port)
        self.lock = threading.Lock()
        self._last_sweep = 0.0  # last global stale-source sweep (C1)
        self.sources_dropped = 0  # sources evicted by the source cap

    def observe(self, src_ip, dst_port, ts, is_syn):
        if not is_syn:
            return
        # Decide under the lock; fire the DB calls AFTER releasing it.
        # The DB calls used to sit inside the lock on the packet path:
        # a DB hiccup stalled every packet behind the lock, and the
        # exception escaped handle() -> _prn -> sniff(), killing live
        # capture (council review 2026-10-18, robustness R1). The burst
        # is consumed (history reset) when the decision is made, so a
        # failed alert write is bounded to one DB attempt per burst --
        # it is logged, not retried on every later SYN of the same scan.
        pending = None
        with self.lock:
            # C1: a source's list is pruned only when THAT source is
            # seen again, so one-shot spoofed sources accumulated for
            # the capture's lifetime. Sweep globally at most once per
            # SCAN_WINDOW: prune every list, drop emptied sources.
            if ts - self._last_sweep >= SCAN_WINDOW:
                self._last_sweep = ts
                sweep_cutoff = ts - SCAN_WINDOW
                for src in list(self.history):
                    kept = [(t, p) for t, p in self.history[src]
                            if t >= sweep_cutoff]
                    if kept:
                        self.history[src] = kept
                    else:
                        del self.history[src]
            hist = self.history.setdefault(src_ip, [])
            hist.append((ts, dst_port))
            cutoff = ts - SCAN_WINDOW
            hist[:] = [(t, p) for t, p in hist if t >= cutoff]
            # C1: hard cap on distinct sources. Past it, evict the
            # sources whose newest SYN is oldest (never the current
            # one) so a spoofed-source flood cannot grow this dict
            # without bound; evictions are counted, not silent.
            if len(self.history) > SCAN_MAX_SOURCES:
                # Council review 2026-12-20 (robustness H1): evict
                # down to 90% of the cap in ONE sort, not by the
                # excess (usually 1). Sorting ~10k sources on every
                # packet past the cap cost ~12 ms/packet and starved
                # capture during the exact spoofed-source flood the
                # cap exists for; hysteresis makes the sort amortized.
                by_age = sorted(
                    (max(t for t, _p in h), src)
                    for src, h in self.history.items()
                    if src != src_ip and h)
                evict_target = (SCAN_MAX_SOURCES
                                - max(1, SCAN_MAX_SOURCES // 10))
                excess = len(self.history) - evict_target
                for _newest, src in by_age[:excess]:
                    del self.history[src]
                    self.sources_dropped += 1
            distinct_ports = {p for _, p in hist}
            if len(distinct_ports) >= SCAN_PORT_THRESHOLD:
                pending = len(distinct_ports)
                self.history[src_ip] = []  # reset after alerting
        if pending is None:
            return
        try:
            if not dbm.recent_alert_kind("port_scan", src_ip,
                                         SCAN_COOLDOWN):
                dbm.add_alert(
                    "port_scan", "High",
                    f"Possible port scan from {src_ip}",
                    f"{src_ip} tried {pending} different"
                    f" ports within {SCAN_WINDOW} seconds.",
                    meaning=("Another computer rapidly knocked on many"
                             " different 'doors' (ports) of this machine"
                             " -- like someone walking down a hallway"
                             " trying every doorknob. That's how"
                             " attackers look for a way in."),
                    is_normal=("On a home network this is rarely normal."
                               " It can occasionally be your router or a"
                               " security tool doing a health check, but"
                               " treat it as suspicious until you know"
                               " which device it was."),
                    what_to_do=("Find the device behind that address"
                                " (your router's device list shows"
                                " what's connected). If you don't"
                                " recognize it, block it there and"
                                " change your Wi-Fi password."),
                    ts=ts,
                )
        except Exception as exc:
            _log(f"port-scan alert for {src_ip} failed, dropped: {exc!r}")


class FlowAggregator:
    """Accumulates per-packet metadata, flushes flow buckets to SQLite.

    Also buffers observed DNS queries (UDP/53 with a DNS question) and
    IP/MAC observations (from the Ethernet header), which are written to
    the dns_queries and arp_observations tables on flush(). It also buffers
    hostname observations (DHCP option 12, mDNS .local names) and per-IP
    TTL sightings (OS guess via TTL heuristics) for the asset inventory."""

    def __init__(self, pcap_mode=False):
        self.pcap_mode = pcap_mode  # H1 (2026-11-30): a pcap-mode
        # aggregator analyzes someone else's capture -- it must never
        # stamp the live capture watermark (see flush()).
        self.local_ips = get_local_ips()
        self.whole_network = whole_network_mode()
        self.lan = lan_subnet() if self.whole_network else None
        self.flows = {}  # (src, dst, sport, dport, proto) -> [pkts, bytes, first, last]
        self.flows_dropped = 0  # new flows dropped at MAX_FLOWS (C1)
        self.dns_buf = []   # [(ts, src_ip, name, qtype)]
        self.dns_dropped = 0  # DNS rows dropped at MAX_DNS_BUF (C1)
        self.arp_buf = []   # [(ts, ip, mac)]
        self.arp_dropped = 0  # ARP rows dropped at MAX_ARP_BUF
        self.hostname_buf = []  # [(ts, mac, ip, hostname, source)]
        self.ttl_map = {}   # ip -> (ttl, ts); bounded below
        self.gateway_ip = None  # default gateway from DHCP option 3
        self._mac_seen = set()  # (ip, mac) already buffered this run
        self.lock = threading.Lock()
        self.scans = ScanTracker()
        self.packets_seen = 0
        self.max_ts = 0  # newest packet timestamp seen (anchor for pcap mode)
        self.started_at = time.time()

    def _direction(self, src, dst):
        if src in self.local_ips:
            return "outbound"
        if dst in self.local_ips:
            return "inbound"
        if self.whole_network and self.lan is not None:
            # Another LAN device talking to the internet: treat it like
            # this machine's own traffic so every rule analyzes it.
            try:
                s_in = ipaddress.ip_address(src) in self.lan
                d_in = ipaddress.ip_address(dst) in self.lan
            except ValueError:
                s_in = d_in = False
            if s_in and not d_in:
                return "outbound"
            if d_in and not s_in:
                return "inbound"
        return "local"

    def _dns_query_row(self, pkt, ts, src):
        """Return a (ts, src_ip, name, qtype) row for a DNS question, or None.

        Only called for UDP packets headed to port 53, so ordinary
        traffic never pays for DNS parsing.
        """
        try:
            dns = pkt.getlayer(DNS)
            if dns is None or getattr(dns, "qr", 1) != 0:
                return None  # not a query (response or no DNS layer)
            qd = getattr(dns, "qd", None)
            if qd is None:
                return None
            name = qd.qname
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            name = str(name).rstrip(".")
            qtype = qd.qtype
            try:
                qtype = int(qtype)
            except (TypeError, ValueError):
                qtype = str(qtype)
            return (ts, src, name, qtype)
        except Exception:
            return None

    def _dhcp_hostname_row(self, pkt, ts, src, eth_mac):
        """Return a (ts, mac, ip, hostname, "dhcp") row, or None.

        DHCP clients announce their hostname in option 12; the client's
        hardware address comes from the BOOTP chaddr field (the IP header
        is often 0.0.0.0 at this point, so the MAC is the useful key).
        """
        if not HAVE_DHCP:
            return None
        try:
            if not pkt.haslayer(DHCP):
                return None
            dhcp = pkt.getlayer(DHCP)
            hostname = None
            for opt in (getattr(dhcp, "options", None) or []):
                if not isinstance(opt, tuple) or len(opt) < 2:
                    continue
                key = opt[0]
                if key == "hostname" or key == 12:
                    hostname = opt[1]
                    break
            if not hostname:
                return None
            if isinstance(hostname, bytes):
                hostname = hostname.decode("utf-8", "replace")
            hostname = str(hostname).strip().strip("\x00")
            if not hostname:
                return None
            mac = eth_mac or ""
            try:
                bootp = pkt.getlayer(BOOTP)
                chaddr = getattr(bootp, "chaddr", b"")
                if chaddr and len(chaddr) >= 6:
                    mac = ":".join(f"{b:02x}" for b in chaddr[:6])
            except Exception:
                pass
            return (ts, (mac or "").lower(), src, hostname, "dhcp")
        except Exception:
            return None

    def _dhcp_router_ip(self, pkt):
        """Default gateway from DHCP option 3 (router), or None.

        DHCP OFFER/ACK packets from the LAN's DHCP server carry the
        router option -- that's the gateway every device routes through.
        Stored to meta on flush; the topology map uses it, falling back
        to the most-connected LAN node when no DHCP was observed.
        """
        if not HAVE_DHCP:
            return None
        try:
            if not pkt.haslayer(DHCP):
                return None
            dhcp = pkt.getlayer(DHCP)
            for opt in (getattr(dhcp, "options", None) or []):
                if not isinstance(opt, tuple) or len(opt) < 2:
                    continue
                if opt[0] == "router" or opt[0] == 3:
                    val = opt[1]
                    if isinstance(val, (list, tuple)):
                        val = val[0] if val else None
                    if isinstance(val, bytes):
                        try:
                            val = val.decode("ascii", "replace")
                        except Exception:
                            return None
                    val = str(val).strip() if val else ""
                    # sanity: dotted quad, not 0.0.0.0
                    parts = val.split(".")
                    if (len(parts) == 4
                            and all(p.isdigit() and 0 <= int(p) <= 255
                                    for p in parts)
                            and val != "0.0.0.0"):
                        return val
        except Exception:
            pass
        return None

    def _mdns_hostname_rows(self, pkt, ts, src, eth_mac):
        """mDNS (.local) name sightings -> [(ts, mac, ip, name, "mdns")].

        Devices announce themselves on UDP/5353 ("myprinter.local").
        Service names (_http._tcp.local) are skipped; only plain host
        labels are kept.
        """
        rows = []
        try:
            dns = pkt.getlayer(DNS)
            if dns is None:
                return rows
            candidates = []
            qd = getattr(dns, "qd", None)
            if qd is not None and getattr(qd, "qname", None):
                candidates.append(qd.qname)
            try:
                ancount = int(getattr(dns, "ancount", 0) or 0)
            except (TypeError, ValueError):
                ancount = 0
            for i in range(min(ancount, 10)):
                try:
                    rr = dns.an[i]
                    if getattr(rr, "rrname", None):
                        candidates.append(rr.rrname)
                except Exception:
                    break
            seen = set()
            for raw in candidates:
                name = raw.decode("utf-8", "replace") if isinstance(
                    raw, bytes) else str(raw)
                name = name.strip().rstrip(".").lower()
                if not name.endswith(".local"):
                    continue
                first = name[:-len(".local")].split(".")[0]
                if not first or first.startswith("_") or first in seen:
                    continue
                seen.add(first)
                rows.append((ts, (eth_mac or "").lower(), src, first,
                             "mdns"))
        except Exception:
            pass
        return rows

    def handle(self, pkt):
        """Process one scapy packet. Never touches payload bytes."""
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            return
        src, dst = ip.src, ip.dst
        ts = float(getattr(pkt, "time", time.time()))
        proto, sport, dport, is_syn = "other", 0, 0, False
        dns_row = None
        dhcp_row = None
        dhcp_gateway = None
        mdns_rows = []
        if pkt.haslayer(TCP):
            t = pkt[TCP]
            proto, sport, dport = "TCP", t.sport, t.dport
            is_syn = bool(t.flags & 0x02) and not bool(t.flags & 0x10)
        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            proto, sport, dport = "UDP", u.sport, u.dport
            if u.dport == 53 and pkt.haslayer(DNS):
                dns_row = self._dns_query_row(pkt, ts, src)
        try:
            size = len(pkt)
        except Exception:
            size = 0

        eth = pkt.getlayer(Ether)
        mac = eth.src if eth is not None else None

        # TTL sighting for the OS guess (asset inventory). Bounded: busy
        # networks see thousands of IPs; keep the freshest 2048.
        try:
            ttl = getattr(ip, "ttl", None)
            if ttl is None:
                ttl = getattr(ip, "hlim", None)  # IPv6
            if ttl:
                if len(self.ttl_map) >= 2048 and src not in self.ttl_map:
                    self.ttl_map.pop(next(iter(self.ttl_map)))
                self.ttl_map[src] = (int(ttl), ts)
        except Exception:
            pass

        # DHCP hostnames (UDP 67/68) and mDNS .local names (UDP 5353).
        # Bounded like the ARP buffer: already-seen names re-record later.
        if pkt.haslayer(UDP):
            try:
                u = pkt[UDP]
                if u.dport in (67, 68) or u.sport in (67, 68):
                    dhcp_row = self._dhcp_hostname_row(pkt, ts, src, mac)
                    dhcp_gateway = self._dhcp_router_ip(pkt)
                if u.dport == 5353 and pkt.haslayer(DNS):
                    mdns_rows = self._mdns_hostname_rows(pkt, ts, src, mac)
            except Exception:
                pass

        self.packets_seen += 1
        if ts > self.max_ts:
            self.max_ts = ts
        # Scan tracking must never kill the packet path: observe()
        # already guards its own DB calls, and this is the belt to its
        # braces -- any surprise there drops this packet's scan
        # tracking, not the capture (2026-10-18 robustness R1).
        try:
            self.scans.observe(src, dport, ts, is_syn)
        except Exception as exc:
            _log(f"scan tracking dropped for one packet: {exc!r}")

        key = (src, dst, sport, dport, proto)
        with self.lock:
            f = self.flows.get(key)
            if f is None:
                if len(self.flows) >= MAX_FLOWS:
                    # C1: at the cap, drop NEW flows (counted) rather
                    # than growing without bound between flushes;
                    # flows already tracked keep aggregating below.
                    self.flows_dropped += 1
                else:
                    self.flows[key] = [1, size, ts, ts]
            else:
                f[0] += 1
                f[1] += size
                f[3] = ts
            if dns_row is not None:
                if len(self.dns_buf) < MAX_DNS_BUF:
                    self.dns_buf.append(dns_row)
                else:
                    self.dns_dropped += 1
            if dhcp_gateway:
                self.gateway_ip = dhcp_gateway  # latest wins; DHCP is chatty
            if dhcp_row is not None and len(self.hostname_buf) < 1000:
                self.hostname_buf.append(dhcp_row)
            if mdns_rows and len(self.hostname_buf) < 1000:
                room = 1000 - len(self.hostname_buf)
                self.hostname_buf.extend(mdns_rows[:room])
            if mac is not None:
                pair = (src, mac)
                if pair not in self._mac_seen:
                    self._mac_seen.add(pair)
                    if len(self._mac_seen) > 5000:
                        # Bound memory on busy networks; already-buffered
                        # pairs will simply be recorded again.
                        self._mac_seen = {pair}
                    # Council review 2026-12-20 (robustness M2):
                    # arp_buf was the one capture buffer with no cap --
                    # a spoofed-MAC flood grew it at packet rate
                    # between flushes. Cap it like dns_buf, counted.
                    if len(self.arp_buf) < MAX_ARP_BUF:
                        self.arp_buf.append((ts, src, mac))
                    else:
                        self.arp_dropped += 1

    def flush(self):
        """Write accumulated buckets to SQLite, reset counters.

        The bucket timestamp is the flow's last-seen packet time, not
        wall-clock time -- so pcap analysis keeps the capture's real
        timeline instead of flattening everything into "now".

        DNS-query and IP/MAC observation buffers flush even when no flow
        rows exist; the last_flow_ts heartbeat is only written when at
        least one flow row was stored."""
        with self.lock:
            items = list(self.flows.items())
            self.flows = {}
            dns_rows = self.dns_buf
            self.dns_buf = []
            arp_rows = self.arp_buf
            self.arp_buf = []
            hostname_rows = self.hostname_buf
            self.hostname_buf = []
            ttl_rows = [(ip, ttl, ts) for ip, (ttl, ts) in self.ttl_map.items()]
            self.ttl_map = {}
            gateway_ip = self.gateway_ip
            flows_dropped, self.flows_dropped = self.flows_dropped, 0
            dns_dropped, self.dns_dropped = self.dns_dropped, 0
            arp_dropped, self.arp_dropped = self.arp_dropped, 0
        if flows_dropped or dns_dropped or arp_dropped:
            # C1 caps bit since the last flush: say so once per flush,
            # never silently (the sensor is under exactly the flood
            # these caps exist for, and the owner should know detail
            # was shed to keep the monitor alive).
            _log(f"flush: memory caps shed {flows_dropped} new flows"
                 f", {dns_dropped} DNS rows and {arp_dropped} ARP rows"
                 f" since the last flush")
        # Each buffer writes in its own guard (2026-10-18 robustness
        # R3): the buffers are already detached above, so one failed
        # insert used to discard every later buffer silently. Now a
        # failure logs the dropped row count and the rest still write.
        if dns_rows:
            try:
                dbm.insert_dns_queries(dns_rows)
            except Exception as exc:
                _log(f"flush: dropped {len(dns_rows)} DNS rows: {exc!r}")
        if gateway_ip:
            # Default gateway seen in DHCP -- the topology map reads this.
            try:
                dbm.set_meta("dhcp_gateway_ip", gateway_ip)
            except Exception as exc:
                _log(f"flush: dropped gateway update: {exc!r}")
        if arp_rows:
            try:
                dbm.insert_arp_observations(arp_rows)
            except Exception as exc:
                _log(f"flush: dropped {len(arp_rows)} ARP rows: {exc!r}")
        if hostname_rows:
            try:
                dbm.insert_hostname_observations(hostname_rows)
            except Exception as exc:
                _log(f"flush: dropped {len(hostname_rows)} hostname"
                     f" rows: {exc!r}")
        if ttl_rows:
            try:
                dbm.record_ttls(ttl_rows)
            except Exception as exc:
                _log(f"flush: dropped {len(ttl_rows)} TTL rows: {exc!r}")
        if not items:
            return 0
        rows = [
            (last, src, dst, sport, dport, proto, pkts, nbytes,
             self._direction(src, dst))
            for (src, dst, sport, dport, proto), (pkts, nbytes, _f, last)
            in items
        ]
        try:
            dbm.insert_flows(rows)
        except Exception as exc:
            _log(f"flush: dropped {len(rows)} flow rows: {exc!r}")
            return 0
        if self.pcap_mode:
            # H1 (2026-11-30): a pcap-mode aggregator analyzes someone
            # else's capture -- never stamp the live capture watermark,
            # even if this flush runs outside an isolation wrapper.
            return len(rows)
        try:
            dbm.set_meta("last_flow_ts", str(time.time()))
        except Exception as exc:
            _log(f"flush: flow heartbeat write failed: {exc!r}")
        return len(rows)


def _flush_loop(agg, stop_event):
    while not stop_event.wait(FLUSH_INTERVAL):
        try:
            agg.flush()
        except Exception as exc:
            _log(f"periodic flush failed: {exc!r}")
    # Final flush on shutdown gets the same guard as the periodic one:
    # a failing last flush must log, not raise out of the flusher
    # thread (2026-10-18 robustness R3).
    try:
        agg.flush()
    except Exception as exc:
        _log(f"final flush failed: {exc!r}")


def _stop_flusher(flusher, flush_stop):
    """Stop the flusher thread and account for its final flush.

    Council review 2026-12-27 (robustness ROB-R6): run_live's finally
    used to set flush_stop and join with a fixed timeout, then return
    regardless -- a final flush still running past the timeout was
    killed silently when the process exited (the flusher is a daemon
    thread), losing the buffered capture data with no log line. Now:
    join with the existing budget; if the thread is still alive, log
    that fact and grant one bounded grace join; if it is STILL alive,
    log the abandonment under the distinct `flush_abandoned:` tag so
    operators can grep for it, and return False. Shutdown is never
    blocked indefinitely. Returns True iff the flusher finished.
    """
    flush_stop.set()
    flusher.join(timeout=FLUSH_INTERVAL + 5)
    if not flusher.is_alive():
        return True
    _log(f"final flush still running after {FLUSH_INTERVAL + 5}s; "
         f"waiting up to {FINAL_FLUSH_GRACE}s more")
    flusher.join(timeout=FINAL_FLUSH_GRACE)
    if not flusher.is_alive():
        return True
    _log("flush_abandoned: final flush did not finish within "
         f"{FLUSH_INTERVAL + 5 + FINAL_FLUSH_GRACE}s; buffered capture "
         "data may be lost")
    return False


def run_live(interface=None, stop_event=None):
    """Sniff live traffic until stop_event is set. Needs root."""
    if not HAVE_SCAPY:
        raise RuntimeError("scapy is not installed (pip install scapy)")
    agg = FlowAggregator()
    stop_event = stop_event or threading.Event()
    # Council review 2026-11-08 (robustness R1): the flusher gets its
    # OWN stop event. The caller's event is shared (run.py passes one
    # event to capture, the monitor loop, and shutdown); setting it in
    # the finally below when sniff() raised turned one transient
    # Npcap/driver error into a permanent outage -- the monitor loop
    # exited at its next wait and the capture watchdog's restart
    # returned instantly on the already-set event.
    flush_stop = threading.Event()
    flusher = threading.Thread(target=_flush_loop, args=(agg, flush_stop),
                               daemon=True)
    flusher.start()
    # Forensic rewind (netmon/rewind.py): when enabled, keep a bounded
    # rolling buffer of raw packets from OUR OWN live capture. Pcap
    # analysis mode (run_pcap) never records -- that is someone else's
    # capture, not this network. maybe_record() is a cheap no-op when
    # the buffer is off; run.py refreshes the flag on a schedule so a
    # config change takes effect without a restart.
    try:
        from . import rewind as rwm
        rwm.refresh()
    except Exception:
        rwm = None

    def _prn(pkt):
        if rwm is not None:
            try:
                rwm.maybe_record(pkt)
            except Exception:
                pass
        # A single bad packet (or a DB hiccup under it) must not kill
        # capture: scapy propagates a prn exception out of sniff()
        # (2026-10-18 robustness R1).
        try:
            return agg.handle(pkt)
        except Exception as exc:
            _log(f"dropped one packet: {exc!r}")
            return None

    try:
        # Loop short sniff() calls (2026-10-18 robustness R2):
        # stop_filter is only checked when a packet arrives, so one
        # unbounded sniff() on an idle or stalled interface never
        # observes stop_event and shutdown hangs while the thread
        # still reports alive. Scapy's timeout is TOTAL elapsed time
        # from the call (verified in scapy/sendrecv.py: stoptime =
        # monotonic() + timeout, and its select wakes at expiry), so
        # each call returns within SNIFF_TIMEOUT seconds even with
        # zero traffic, and the loop re-checks stop_event.
        # Council review 2026-12-13 (robustness ROB-2): a sniff() that
        # RAISES -- a transient Npcap/driver failure on Windows (service
        # stop, interface removal, sleep/resume, USB Wi-Fi drop) -- must
        # not kill the capture thread. The pipeline's restart budget
        # (3/hour) burned in seconds while the driver was still down,
        # leaving capture blind for the rest of the hour. Log, back off
        # (interruptible by stop_event), and re-enter the loop; only the
        # caller's stop ends capture.
        backoff = SNIFF_BACKOFF_START
        while not stop_event.is_set():
            try:
                sniff(iface=interface, prn=_prn, store=False,
                      timeout=SNIFF_TIMEOUT,
                      stop_filter=lambda _p: stop_event.is_set())
                backoff = SNIFF_BACKOFF_START
            except Exception as exc:
                _log(f"sniff failed: {exc!r}; retrying in {backoff:g}s")
                if stop_event.wait(backoff):
                    break
                backoff = min(backoff * 2, SNIFF_BACKOFF_MAX)
    finally:
        # Stop only OUR flusher (see flush_stop above) -- never the
        # caller's shared event. At real shutdown the caller sets the
        # shared event, the sniff loop above exits within
        # SNIFF_TIMEOUT, and this finally still runs the final flush.
        # _stop_flusher (ROB-R6) owns the join: a final flush that
        # outlives the join budget is waited on once more and, failing
        # that, logged as abandoned -- never silently dropped.
        _stop_flusher(flusher, flush_stop)
    return agg


def run_pcap(path):
    """One-shot: process a pcap file, return (aggregator, alerts_raised).

    Council review: rdpcap() loads the whole file into memory as Packet
    objects (10-20x RAM expansion), so a large upload could OOM the box --
    PcapReader streams one packet at a time instead."""
    if not HAVE_SCAPY:
        raise RuntimeError("scapy is not installed (pip install scapy)")
    agg = FlowAggregator(pcap_mode=True)
    try:
        with PcapReader(path) as reader:
            for pkt in reader:
                try:
                    agg.handle(pkt)
                except Exception:
                    continue
    except Exception:
        # Council review 2026-11-01 (robustness M2): a corrupt,
        # truncated-header, or wrong-format file raises out of
        # PcapReader instead of yielding packets. Keep whatever was
        # aggregated before the failure rather than losing the run.
        print(f"run_pcap: stopped early on unreadable capture data "
              f"in {path}", file=sys.stderr)
    agg.flush()
    return agg
