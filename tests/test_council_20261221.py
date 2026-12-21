"""Council review 2026-12-21 -- reverse_dns in-flight thread bound.

Robustness M3 (deferred from the 2026-12-20 weekly review):
threatintel.reverse_dns() spawned one daemon thread per uncached IP
and stopped waiting after 3s, but a blocked gethostbyaddr kept its
thread alive -- on a dead resolver, a dashboard page over many
external IPs accumulated threads without bound. Reproduced by the
head at HEAD 31d4624: 3 lookups against a 30s-blocking resolver left
3 lingering threads (active_count 1 -> 4).

Fix: a module-level BoundedSemaphore (_RDNS_MAX_INFLIGHT = 4) gates
thread spawns. A saturated call returns "" (the existing timeout
outcome), writes the short-TTL negative cache, and logs one stderr
line; the worker releases its slot in a finally block.

Run: python -m unittest discover -s tests -v
"""
import io
import json
import os
import socket
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import db as dbm
from netmon import threatintel as tim

from helpers import ScratchDbTestCase


class ReverseDnsInflightBoundTests(ScratchDbTestCase):
    IP = "203.0.113.21"

    def _cached(self, ip):
        raw = dbm.get_meta(f"ti_rdns_{ip}")
        return json.loads(raw) if raw else None

    def _drain_slots(self):
        # Acquire every slot so the next lookup sees saturation.
        for _ in range(tim._RDNS_MAX_INFLIGHT):
            self.assertTrue(tim._rdns_slots.acquire(blocking=False))
        self.addCleanup(self._release_all)

    def _release_all(self):
        for _ in range(tim._RDNS_MAX_INFLIGHT):
            try:
                tim._rdns_slots.release()
            except ValueError:
                break

    def test_saturated_returns_empty_without_spawning(self):
        self._drain_slots()
        before = threading.active_count()
        err = io.StringIO()
        with mock.patch.object(socket, "gethostbyaddr") as gh, \
                redirect_stderr(err):
            self.assertEqual(tim.reverse_dns(self.IP), "")
        gh.assert_not_called()
        self.assertEqual(threading.active_count(), before)
        # The skip is visible and negative-cached (short TTL), so the
        # IP is not retried on every page view while saturated.
        self.assertIn("already in flight", err.getvalue())
        cached = self._cached(self.IP)
        self.assertIsNotNone(cached)
        self.assertTrue(cached.get("neg"))

    def test_completed_lookup_still_returns_and_caches(self):
        with mock.patch.object(
                socket, "gethostbyaddr",
                return_value=("host.example.com", [], [self.IP])):
            self.assertEqual(tim.reverse_dns(self.IP),
                             "host.example.com")
        cached = self._cached(self.IP)
        self.assertEqual(cached.get("name"), "host.example.com")
        self.assertFalse(cached.get("neg"))
        # The worker released its slot.
        self.assertTrue(tim._rdns_slots.acquire(blocking=False))
        tim._rdns_slots.release()

    def test_timed_out_worker_releases_slot_when_it_finishes(self):
        gate = threading.Event()

        def hang(ip):
            gate.wait(10)
            return ("late.example.com", [], [ip])

        with mock.patch.object(socket, "gethostbyaddr", hang):
            start = time.time()
            self.assertEqual(tim.reverse_dns(self.IP), "")
            # The caller still waits only ~3s, not for the resolver.
            self.assertLess(time.time() - start, 8)
            # While the worker is blocked, exactly MAX-1 slots remain.
            held = 0
            while tim._rdns_slots.acquire(blocking=False):
                held += 1
            self.assertEqual(held, tim._RDNS_MAX_INFLIGHT - 1)
            for _ in range(held):
                tim._rdns_slots.release()
            gate.set()
            # Once the worker finishes, its finally releases the slot:
            # all slots become acquirable again.
            deadline = time.time() + 5
            acquired = 0
            while time.time() < deadline and \
                    acquired < tim._RDNS_MAX_INFLIGHT:
                if tim._rdns_slots.acquire(blocking=False):
                    acquired += 1
                else:
                    time.sleep(0.05)
            self.assertEqual(acquired, tim._RDNS_MAX_INFLIGHT)
            for _ in range(acquired):
                tim._rdns_slots.release()


if __name__ == "__main__":
    unittest.main()
