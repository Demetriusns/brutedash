"""Tests for the 2026-11-30 robustness H1 fix (council review 2026-11-29):

CLI `--pcap` analysis wrote a foreign capture into the production DB and
could email real alerts. The dashboard's own /pcap route was already
isolated (B2); the CLI path was not.

- H1a: the CLI `--pcap` subprocess leaves the production DB untouched
  (no flows, no alerts, no last_flow_ts watermark) while still printing
  its analysis.
- H1b: `run_pcap` never stamps `last_flow_ts`, even outside an isolation
  wrapper (pcap-mode aggregator).
- H1c: a live-mode aggregator still stamps `last_flow_ts` on flush.

Run: python -m unittest discover -s tests -v
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import ScratchDbTestCase

from netmon import capture as capm
from netmon import db as dbm

try:
    from scapy.all import Ether, IP, TCP, wrpcap
    _HAVE_SCAPY = True
except ImportError:  # scapy not installed: skip pcap tests
    _HAVE_SCAPY = False

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")


def _build_scan_pcap(path, count=200):
    """A port-scan pattern: one external source, SYNs to many ports."""
    pkts = []
    for i in range(count):
        pkts.append(Ether() / IP(src="203.0.113.7", dst="192.168.1.10")
                    / TCP(sport=40000 + i, dport=20 + i, flags="S"))
    wrpcap(path, pkts)
    return count


def _meta(db_path, key):
    if not os.path.exists(db_path):
        return None
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute(
            "SELECT value FROM meta WHERE key=?", (key,)).fetchall()
    except sqlite3.Error:
        return None
    finally:
        con.close()
    return rows[0][0] if rows else None


def _count(db_path, table):
    if not os.path.exists(db_path):
        return 0
    con = sqlite3.connect(db_path)
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        con.close()


@unittest.skipUnless(_HAVE_SCAPY, "pcap tests need scapy")
class CliPcapIsolationTests(unittest.TestCase):
    """H1a: the CLI --pcap subprocess must not touch the production DB."""

    def test_cli_pcap_leaves_production_db_untouched(self):
        with tempfile.TemporaryDirectory(prefix="h1-cli-") as tmp:
            # Scratch copy of the netmon package: its netmon.db is the
            # "production" DB for this run. Drop __pycache__ so the
            # subprocess compiles the edited sources, and drop any
            # dev-database files so the run starts from a clean slate.
            pkg = os.path.join(tmp, "netmon")
            shutil.copytree(
                os.path.join(REPO_ROOT, "netmon"), pkg,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.db", "*.db-wal", "*.db-shm"))
            pcap = os.path.join(tmp, "scan.pcap")
            _build_scan_pcap(pcap)
            home = os.path.join(tmp, "home")
            os.mkdir(home)
            # Minimal, deterministic child env: no inherited credentials
            # of any kind, so the summary always takes the rule-based
            # path and nothing sensitive can leak into the child.
            env = {"PATH": os.environ.get("PATH", ""),
                   "HOME": home,
                   "PYTHONPATH": tmp,
                   "LANG": "C.UTF-8"}
            proc = subprocess.run(
                [sys.executable, "-m", "netmon.run",
                 "--pcap", pcap],
                cwd=tmp, env=env, capture_output=True, text=True,
                timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            # The analysis itself ran (not a vacuous pass): packets were
            # processed and the scan finding printed.
            self.assertIn("Processed 200 packets", proc.stdout)
            self.assertIn("Possible port scan from 203.0.113.7",
                          proc.stdout)
            self.assertIn("production data untouched", proc.stdout)
            # ... and none of it landed in the production DB.
            prod_db = os.path.join(pkg, "netmon.db")
            self.assertEqual(_count(prod_db, "flows"), 0)
            self.assertEqual(_count(prod_db, "alerts"), 0)
            self.assertIsNone(_meta(prod_db, "last_flow_ts"))


@unittest.skipUnless(_HAVE_SCAPY, "pcap tests need scapy")
class RunPcapWatermarkTests(ScratchDbTestCase):
    """H1b/H1c: pcap-mode flush never stamps the watermark; live does."""

    def test_run_pcap_does_not_stamp_last_flow_ts(self):
        with tempfile.TemporaryDirectory(prefix="h1-pcap-") as tmp:
            pcap = os.path.join(tmp, "scan.pcap")
            _build_scan_pcap(pcap)
            scratch = os.path.join(tmp, "scratch.db")
            with dbm.isolated_db(scratch):
                agg = capm.run_pcap(pcap)
                self.assertEqual(agg.packets_seen, 200)
                # Flows did land in the scratch DB: the analysis ran.
                self.assertGreater(
                    dbm.query("SELECT COUNT(*) FROM flows")[0][0], 0)
            self.assertIsNone(_meta(scratch, "last_flow_ts"))

    def test_live_aggregator_flush_still_stamps_last_flow_ts(self):
        with tempfile.TemporaryDirectory(prefix="h1-live-") as tmp:
            scratch = os.path.join(tmp, "scratch.db")
            with dbm.isolated_db(scratch):
                agg = capm.FlowAggregator()
                self.assertFalse(agg.pcap_mode)
                pkt = (Ether() / IP(src="203.0.113.7",
                                    dst="192.168.1.10")
                       / TCP(sport=40000, dport=22, flags="S"))
                agg.handle(pkt)
                self.assertEqual(agg.flush(), 1)
                self.assertIsNotNone(_meta(scratch, "last_flow_ts"))


if __name__ == "__main__":
    unittest.main()
