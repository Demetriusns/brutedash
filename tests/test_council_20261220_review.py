"""Tests for the 2026-12-20 weekly council review batch.

Quorum: pcap flagged by 2 of 3 reviewers (robustness M1 + UX High);
robustness H1/H2 head-agreed as critical-in-effect (measured sensor
starvation / indefinite monitor-loop wedge). Batch:
- H1 ScanTracker eviction hysteresis (capture.py)
- H2 feeds step timeout + total download deadline (run.py/threatintel.py)
- M1 /pcap upload temp file closed before save on Windows (dashboard.py)
- M2 arp_buf cap (capture.py)
- L1 duplicate_attempts skips empty usernames (detector.py)
- L2 get_local_ips socket leak on failure (capture.py)

Run: python -m unittest discover -s tests
"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import capture as capm
from netmon import threatintel as tim
from detector import detect_cadence

try:
    from netmon import dashboard as dashm
except Exception:
    dashm = None


class ScanTrackerHysteresisTests(unittest.TestCase):
    def test_eviction_amortizes_to_target(self):
        tr = capm.ScanTracker()
        ts = 1000.0
        for i in range(capm.SCAN_MAX_SOURCES + 1):
            tr.observe(f"10.{i // 256}.{i % 256}.1", 80, ts, True)
        # One sort evicted down to 90% of the cap, not by 1.
        target = capm.SCAN_MAX_SOURCES - capm.SCAN_MAX_SOURCES // 10
        self.assertEqual(len(tr.history), target)
        self.assertEqual(tr.sources_dropped,
                         capm.SCAN_MAX_SOURCES + 1 - target)
        # The next packets do NOT trigger another eviction sort.
        for i in range(500):
            tr.observe(f"11.{i // 256}.{i % 256}.1", 80, ts, True)
        self.assertEqual(len(tr.history), target + 500)
        self.assertEqual(tr.sources_dropped,
                         capm.SCAN_MAX_SOURCES + 1 - target)


@unittest.skipUnless(capm.HAVE_SCAPY,
                     "handle() needs scapy packet layers")
class ArpBufCapTests(unittest.TestCase):
    def test_arp_buf_capped_and_counted(self):
        from scapy.all import Ether, IP, TCP
        agg = capm.FlowAggregator()
        with mock.patch.object(capm, "MAX_ARP_BUF", 5):
            for i in range(10):
                mac = f"aa:bb:cc:dd:ee:{i:02x}"
                pkt = (Ether(src=mac, dst="11:22:33:44:55:66")
                       / IP(src="203.0.113.9", dst="192.168.1.5")
                       / TCP(sport=4444, dport=80, flags="S"))
                agg.handle(pkt)
        self.assertEqual(len(agg.arp_buf), 5)
        self.assertEqual(agg.arp_dropped, 5)


class GetLocalIpsSocketTests(unittest.TestCase):
    def test_socket_closed_when_connect_fails(self):
        closed = []

        class FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                closed.append(True)
                return False

            def connect(self, _addr):
                raise OSError("no route")

        with mock.patch.object(capm.socket, "socket",
                               return_value=FakeSock()), \
                mock.patch.object(capm.socket, "getaddrinfo",
                                  return_value=[]):
            ips = capm.get_local_ips()
        self.assertIn("127.0.0.1", ips)
        self.assertEqual(closed, [True])


class FeedDeadlineTests(unittest.TestCase):
    def test_drip_feed_hits_total_deadline(self):
        url = "https://urlhaus.abuse.ch/downloads/hostfile/"

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def geturl(self):
                return url

            def read(self, _n):
                return b"x" * 1024  # never EOF: a drip feed

        ticks = iter([0.0, 0.0, 10_000.0, 10_000.0])
        with mock.patch.object(tim, "urlopen", return_value=Resp()), \
                mock.patch.object(tim.time, "monotonic",
                                  side_effect=lambda: next(ticks)):
            with self.assertRaises(ValueError):
                tim._fetch_url(url)


class DuplicateEmptyUserTests(unittest.TestCase):
    def test_empty_user_never_fires_duplicate_attempts(self):
        lines = [
            f"Oct  2 19:00:00 host sshd[{100 + i}]: Failed password"
            f" from 203.0.113.7 port 22 ssh2"
            for i in range(6)
        ]
        tmp = tempfile.NamedTemporaryFile("w", suffix=".log",
                                          delete=False)
        tmp.write("\n".join(lines) + "\n")
        tmp.close()
        try:
            out = detect_cadence(tmp.name)
        finally:
            os.unlink(tmp.name)
        self.assertNotIn("duplicate_attempts",
                         [f["kind"] for f in out])


@unittest.skipUnless(dashm is not None, "dashboard module unavailable")
class PcapUploadTempfileTests(unittest.TestCase):
    def test_pcap_source_closes_temp_before_save(self):
        # Windows regression guard: the upload handler must not call
        # f.save() on a still-open NamedTemporaryFile handle.
        import inspect
        src = inspect.getsource(dashm.pcap)
        self.assertIn("tmp.close()", src)
        self.assertLess(src.index("tmp.close()"),
                        src.index("f.save(path)"))


if __name__ == "__main__":
    unittest.main()
