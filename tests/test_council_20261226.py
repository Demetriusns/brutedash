"""Council 2026-12-26 — robustness: watchdog thread death.

The 2026-10-11 review guarded the watchdog's DB calls, but
Watchdog.run() had no top-level cycle guard and run.py supervised
only the capture thread: any other unexpected cycle error (head
reproduction: ping_once patched to raise — the pool.map result
iterator re-raises it inside run()) killed the thread forever while
watchdog.current() kept reporting the last status as if live.

Now: each cycle runs inside a guard (log one line, stamp last_cycle,
keep pinging), and pipeline.ensure_watchdog mirrors ensure_capture
(bounded restarts, gave_up, window slide re-arms, never raises) so
the monitor loop can restart a watchdog that still dies.

Council: innovation APPLY + repair APPLY = quorum
(run-2026-12-26-robust-watchdog-r3). Research's REJECT was the
recurring procedural brief-format objection; repair's earlier
REJECT claimed the guard was missing — that is the change itself.

No live network: ping_once is mocked throughout.
"""
import contextlib
import io
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import fresh_db as _fresh_db, restore_db as _restore_db
from netmon import pipeline as pipelinem
from netmon import watchdog as wdm


class WatchdogCycleGuardTests(unittest.TestCase):
    def setUp(self):
        self._db = _fresh_db()

    def tearDown(self):
        _restore_db(*self._db)

    def test_cycle_exception_keeps_thread_alive_and_pinging(self):
        calls = {"n": 0}

        def flaky_ping(host):
            calls["n"] += 1
            if calls["n"] <= 2:
                raise RuntimeError("boom in cycle")
            return True

        wd = wdm.Watchdog(targets=["t1|127.0.0.1"], interval=0.05)
        with mock.patch.object(wdm, "ping_once", side_effect=flaky_ping):
            wd.start()
            try:
                deadline = time.time() + 5
                while calls["n"] <= 4 and time.time() < deadline:
                    time.sleep(0.05)
                alive = wd.is_alive()
            finally:
                wd.stop()
                wd.join(timeout=5)
        self.assertTrue(alive, "watchdog thread died on a cycle exception")
        self.assertGreater(calls["n"], 4,
                           "watchdog stopped pinging after cycle failures")
        self.assertTrue(wd.status["t1"]["up"])

    def test_last_cycle_advances(self):
        wd = wdm.Watchdog(targets=["t1|127.0.0.1"], interval=0.05)
        self.assertEqual(wd.last_cycle, 0.0)
        with mock.patch.object(wdm, "ping_once", return_value=True):
            wd.start()
            try:
                deadline = time.time() + 5
                while not wd.last_cycle and time.time() < deadline:
                    time.sleep(0.02)
                first = wd.last_cycle
                deadline = time.time() + 5
                while wd.last_cycle <= first and time.time() < deadline:
                    time.sleep(0.02)
                second = wd.last_cycle
            finally:
                wd.stop()
                wd.join(timeout=5)
        self.assertGreater(first, 0.0)
        self.assertGreater(second, first)


class EnsureWatchdogTests(unittest.TestCase):
    def test_alive_watchdog_is_ok(self):
        state = {"thread": object(), "restarts": [], "gave_up": False}
        started = {"n": 0}
        out = pipelinem.ensure_watchdog(
            state, lambda: True,
            lambda: started.__setitem__("n", started["n"] + 1))
        self.assertEqual(out, "ok")
        self.assertEqual(started["n"], 0)

    def test_dead_watchdog_restarted_then_gave_up(self):
        state = {"thread": None, "restarts": [], "gave_up": False}
        now = time.time()
        started = {"n": 0}

        def _start():
            started["n"] += 1
            return object()

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                pipelinem.ensure_watchdog(state, lambda: False, _start,
                                          now=now, max_restarts=2),
                "restarted")
            self.assertEqual(
                pipelinem.ensure_watchdog(state, lambda: False, _start,
                                          now=now + 1, max_restarts=2),
                "restarted")
            self.assertEqual(
                pipelinem.ensure_watchdog(state, lambda: False, _start,
                                          now=now + 2, max_restarts=2),
                "gave_up")
            self.assertEqual(
                pipelinem.ensure_watchdog(state, lambda: False, _start,
                                          now=now + 3, max_restarts=2),
                "gave_up")
        self.assertEqual(started["n"], 2)
        self.assertIsNotNone(state["thread"])

    def test_window_sliding_clear_re_arms(self):
        old = time.time() - 4000
        state = {"thread": None, "restarts": [old, old], "gave_up": True}
        with contextlib.redirect_stderr(io.StringIO()):
            out = pipelinem.ensure_watchdog(state, lambda: False,
                                            lambda: object())
        self.assertEqual(out, "restarted")
        self.assertFalse(state["gave_up"])

    def test_start_failure_counts_toward_bound(self):
        state = {"thread": None, "restarts": [], "gave_up": False}

        def _boom():
            raise RuntimeError("no ping")

        with contextlib.redirect_stderr(io.StringIO()) as err:
            out = pipelinem.ensure_watchdog(state, lambda: False, _boom,
                                            max_restarts=1)
        self.assertEqual(out, "gave_up")
        self.assertIn("watchdog restart failed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
