"""Tests for the 2026-12-20 council robustness fix (Warden daily build).

- inbound_evidence() must skip corrupt service-port entries instead of
  raising: the flow-row loop in the same function and _safe_port()
  already guard per entry, but the service_ports set comprehension
  did not -- ['3389', 'bad'] raised ValueError and [None] raised
  TypeError (both reproduced 2026-12-20).
- Valid entries in a mixed set must still produce evidence; numeric
  strings still count as ports; a corrupt-only set returns (False, []).

Run: python -m unittest discover -s tests
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import db as dbm
from netmon import attacksurface as asm

from helpers import fresh_db as _fresh_db, restore_db as _restore_db

NOW = 1700000000.0
PUB = "93.184.216.34"  # example.com: is_global, safe in tests


class InboundEvidenceCorruptPortsTests(unittest.TestCase):
    def setUp(self):
        self._db = _fresh_db()

    def tearDown(self):
        _restore_db(*self._db)

    def _seed_inbound(self):
        dbm.insert_flows([
            (NOW, PUB, "192.168.1.20", 41234, 3389, "TCP", 10, 5000,
             "inbound"),
        ])

    def test_corrupt_only_set_returns_false_empty(self):
        for bad in (["bad"], [None], ["80x"], [None, "x"], [""]):
            reachable, evidence = asm.inbound_evidence(
                "192.168.1.20", bad, now=NOW + 10)
            self.assertFalse(reachable, bad)
            self.assertEqual(evidence, [], bad)

    def test_mixed_corrupt_and_valid_still_finds_evidence(self):
        self._seed_inbound()
        reachable, evidence = asm.inbound_evidence(
            "192.168.1.20", [3389, None, "bad", "80x"], now=NOW + 10)
        self.assertTrue(reachable)
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["port"], 3389)

    def test_numeric_string_port_still_works(self):
        self._seed_inbound()
        reachable, evidence = asm.inbound_evidence(
            "192.168.1.20", ["3389"], now=NOW + 10)
        self.assertTrue(reachable)
        self.assertEqual(evidence[0]["port"], 3389)

    def test_none_service_ports_still_ok(self):
        reachable, evidence = asm.inbound_evidence(
            "192.168.1.20", None, now=NOW + 10)
        self.assertFalse(reachable)
        self.assertEqual(evidence, [])


if __name__ == "__main__":
    unittest.main()
