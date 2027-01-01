"""Robustness R6 (2026-12-27 weekly council review, shipped 2027-01-01):
the final capture flush can be silently abandoned at shutdown.

Before the fix, run_live()'s finally set the flusher's private stop
event and joined with timeout=FLUSH_INTERVAL+5, then returned
regardless. The flusher is a daemon thread, so a final flush still
running past the 20s budget (large buffers, slow/locked SQLite) was
killed when the process exited and the buffered capture data was lost
with no log line. _stop_flusher() now grants one bounded grace join
and logs the abandonment under the distinct `flush_abandoned:` tag.
"""
import contextlib
import io
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import capture as capm


class _StubFlusher:
    """Duck-typed thread: dies after `die_after` join() calls."""

    def __init__(self, die_after):
        self.die_after = die_after
        self.joins = []

    def join(self, timeout=None):
        self.joins.append(timeout)

    def is_alive(self):
        return len(self.joins) < self.die_after


class TestStopFlusher(unittest.TestCase):
    def _run(self, flusher):
        stop = threading.Event()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = capm._stop_flusher(flusher, stop)
        return result, stop, err.getvalue()

    def test_finishes_on_first_join_returns_true_silently(self):
        result, stop, err = self._run(_StubFlusher(die_after=1))
        self.assertTrue(result)
        self.assertTrue(stop.is_set())
        self.assertEqual(err, "")

    def test_finishes_during_grace_returns_true_and_logs_wait(self):
        flusher = _StubFlusher(die_after=2)
        result, _stop, err = self._run(flusher)
        self.assertTrue(result)
        self.assertIn("still running", err)
        self.assertNotIn("flush_abandoned:", err)
        self.assertEqual(flusher.joins,
                         [capm.FLUSH_INTERVAL + 5, capm.FINAL_FLUSH_GRACE])

    def test_alive_after_grace_returns_false_and_logs_abandonment(self):
        flusher = _StubFlusher(die_after=99)
        result, _stop, err = self._run(flusher)
        self.assertFalse(result)
        self.assertIn("still running", err)
        self.assertIn("flush_abandoned:", err)
        self.assertEqual(len(flusher.joins), 2)  # never joins a 3rd time

    def test_real_flusher_thread_final_flush_completes(self):
        flushed = []

        class _Agg:
            def flush(self):
                flushed.append(1)
                return 0

        stop = threading.Event()
        flusher = threading.Thread(target=capm._flush_loop,
                                   args=(_Agg(), stop), daemon=True)
        flusher.start()
        result = capm._stop_flusher(flusher, stop)
        self.assertTrue(result)
        self.assertFalse(flusher.is_alive())
        self.assertEqual(len(flushed), 1)  # exactly the final flush

    def test_run_live_uses_helper(self):
        with open(capm.__file__, encoding="utf-8") as fh:
            src = fh.read()
        run_live_src = src[src.index("def run_live"):]
        self.assertIn("_stop_flusher(flusher, flush_stop)", run_live_src)
        self.assertNotIn("flusher.join(", run_live_src)


if __name__ == "__main__":
    unittest.main()
