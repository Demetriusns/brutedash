"""Tests for ROB-R7: a restarted watchdog must be stopped on shutdown.

Weekly council review 2026-12-27, ROB-R7 (Medium): run.py's monitor
loop supervises the ping watchdog (pipeline.ensure_watchdog) and a
restart stores a FRESH Watchdog in watchdog_state["thread"], but
main()'s finally block called stop() only on the ORIGINAL watchdog
object -- so a restarted watchdog was never stopped and kept pinging
(and writing status/outage rows) during shutdown.

Fix (council 2026-12-30: research APPLY + repair APPLY + innovation
APPLY = quorum): run._stop_watchdogs(state, fallback) stops the
current watchdog in state["thread"] plus the fallback original when
it is a different object; a failing stop() is logged to stderr, never
raises, and never skips the other watchdog. main()'s finally wires
the helper. Run: python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import run as runm


class _FakeWatchdog:
    def __init__(self, raises=False):
        self.stops = 0
        self._raises = raises

    def stop(self):
        self.stops += 1
        if self._raises:
            raise RuntimeError("stop boom")


class TestStopWatchdogs(unittest.TestCase):
    def test_restarted_watchdog_is_stopped(self):
        original = _FakeWatchdog()
        restarted = _FakeWatchdog()
        runm._stop_watchdogs({"thread": restarted}, original)
        self.assertEqual(restarted.stops, 1)

    def test_original_stopped_when_no_restart(self):
        original = _FakeWatchdog()
        runm._stop_watchdogs({"thread": original}, original)
        # Same object in both slots: stopped exactly once.
        self.assertEqual(original.stops, 1)

    def test_both_stopped_when_they_differ(self):
        original = _FakeWatchdog()
        restarted = _FakeWatchdog()
        runm._stop_watchdogs({"thread": restarted}, original)
        self.assertEqual(restarted.stops, 1)
        self.assertEqual(original.stops, 1)

    def test_none_thread_and_no_fallback_is_safe(self):
        runm._stop_watchdogs({"thread": None})
        runm._stop_watchdogs({})
        runm._stop_watchdogs(None)

    def test_fallback_stopped_when_state_thread_missing(self):
        original = _FakeWatchdog()
        runm._stop_watchdogs({"thread": None}, original)
        self.assertEqual(original.stops, 1)

    def test_raising_stop_does_not_raise_or_skip_the_other(self):
        bad = _FakeWatchdog(raises=True)
        good = _FakeWatchdog()
        runm._stop_watchdogs({"thread": bad}, good)
        self.assertEqual(bad.stops, 1)
        self.assertEqual(good.stops, 1)


class TestMainFinallyWiring(unittest.TestCase):
    def test_finally_uses_helper_with_state_and_original(self):
        path = os.path.join(os.path.dirname(__file__), "..",
                            "netmon", "run.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("_stop_watchdogs(watchdog_state, watchdog)", src)


if __name__ == "__main__":
    unittest.main()
