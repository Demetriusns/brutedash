"""Council review 2026-12-13 -- robustness ROB-1 + ROB-2.

ROB-1 (High, netmon/relay.py): relay_active() held _RELAY_LOCK across
its subprocess probe (10 s timeout per call, two calls sequentially on
the POSIX fallback -- up to ~20 s). Every /api/stats poll calls it, so
once the 15 s cache expired one slow tasklist/pgrep blocked ALL
concurrent dashboard threads. Fix: double-checked locking -- cache is
tested under the lock, the probe runs unlocked, the lock is re-taken
only to store the result.

ROB-2 (High, netmon/capture.py): run_live()'s loop had no guard around
sniff(). A transient Npcap/driver failure on Windows raised straight
out, killed the capture thread, and the pipeline burned its 3
restarts/hour in seconds -- capture stayed blind for the rest of the
hour. Fix: catch the failure, log it, back off interruptibly
(SNIFF_BACKOFF_START -> SNIFF_BACKOFF_MAX), and re-enter the loop;
only the caller's stop event ends capture.

Run: python -m unittest discover -s tests -v
"""
import contextlib
import io
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import capture as capm
from netmon import relay as relaym

from helpers import fresh_db as _fresh_db, restore_db as _restore_db


class _ScratchDb(unittest.TestCase):
    def setUp(self):
        self._db = _fresh_db()

    def tearDown(self):
        _restore_db(*self._db)


# --- ROB-1: relay probe must not hold the lock ---------------------------


class RelayLockTests(unittest.TestCase):
    def setUp(self):
        relaym._RELAY_CACHE["at"] = 0  # bust cache before each test

    def tearDown(self):
        relaym._RELAY_CACHE["at"] = 0

    def test_lock_is_free_during_probe(self):
        seen = {}

        def _run(*_a, **_kw):
            # If relay_active() still held _RELAY_LOCK across the
            # subprocess call (the old code), this acquire times out.
            seen["acquired"] = relaym._RELAY_LOCK.acquire(timeout=2)
            if seen["acquired"]:
                relaym._RELAY_LOCK.release()
            return mock.Mock(returncode=0, stdout="")

        with mock.patch.object(relaym.subprocess, "run", side_effect=_run):
            self.assertTrue(relaym.relay_active())
        self.assertTrue(seen.get("acquired"))

    def test_probe_result_is_cached_within_ttl(self):
        calls = []

        def _run(*_a, **_kw):
            calls.append(1)
            return mock.Mock(returncode=0, stdout="")

        with mock.patch.object(relaym.subprocess, "run", side_effect=_run):
            self.assertTrue(relaym.relay_active())
            self.assertTrue(relaym.relay_active())
        self.assertEqual(len(calls), 1)  # second call served from cache

    def test_probe_failure_is_false_and_never_raises(self):
        with mock.patch.object(relaym.subprocess, "run",
                               side_effect=OSError("tasklist gone")):
            self.assertFalse(relaym.relay_active())


# --- ROB-2: a raising sniff() must not kill capture ----------------------


@unittest.skipUnless(capm.HAVE_SCAPY, "run_live needs scapy")
class RunLiveSniffFailureTests(_ScratchDb):
    def test_sniff_failures_are_retried_until_stop(self):
        calls = []
        stop = threading.Event()

        def _fake_sniff(**_kwargs):
            calls.append(1)
            if len(calls) < 3:
                raise RuntimeError("Npcap driver hiccup")
            stop.set()

        with mock.patch.object(capm, "sniff", side_effect=_fake_sniff), \
                mock.patch.object(capm, "SNIFF_BACKOFF_START", 0.01), \
                mock.patch.object(capm, "SNIFF_BACKOFF_MAX", 0.02), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            agg = capm.run_live(interface="fake0", stop_event=stop)
        self.assertIsNotNone(agg)  # returned, did not raise out
        self.assertEqual(len(calls), 3)
        self.assertIn("sniff failed", err.getvalue())

    def test_stop_during_backoff_exits_promptly(self):
        stop = threading.Event()

        def _fake_sniff(**_kwargs):
            raise OSError("interface removed")

        result = {}

        def _run():
            with contextlib.redirect_stderr(io.StringIO()):
                result["agg"] = capm.run_live(interface="fake0",
                                              stop_event=stop)

        with mock.patch.object(capm, "sniff", side_effect=_fake_sniff), \
                mock.patch.object(capm, "SNIFF_BACKOFF_START", 30), \
                mock.patch.object(capm, "SNIFF_BACKOFF_MAX", 30):
            t = threading.Thread(target=_run, daemon=True)
            t.start()
            time.sleep(0.3)
            stop.set()  # the wait must observe this, not sleep 30 s
            t.join(timeout=5)
        self.assertFalse(t.is_alive())
        self.assertIsNotNone(result.get("agg"))


if __name__ == "__main__":
    unittest.main()
