"""Retention prune is bounded per pass -- council review 2026-11-29,
robustness H2. Shipped 2026-12-01 (daily build).

Pre-fix `netmon/run.py` called `safe_step("retention", _retention)`
with NO timeout (every other long step carries
`timeout=DETECT_INTERVAL`), and `retention.prune_once()` looped
`DELETE ... LIMIT batch` until every expired row was gone -- total time
unbounded in the expired-row count. On a legacy DB that is minutes of
sequential deletes on the loop thread: no detection pass, no loop tick,
and the loop trips its own loop-down self-alert.

Post-fix (council innovation APPLY, head decision 2026-12-01):
  * the retention step carries `timeout=DETECT_INTERVAL` in run.py;
  * each prune pass is bounded by a wall-clock budget
    (`retention.prune_max_seconds`, default 30) and a per-table batch
    cap (`retention.prune_max_batches`, default 12);
  * a pass that hits either bound stops with expired rows remaining and
    logs how many remain; the "last run" stamp is written only by a
    COMPLETE pass, so the next loop tick resumes the backlog instead of
    waiting a full prune interval.

Run: python -m unittest discover -s tests -v
"""
import ast
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import fresh_db as _fresh_db, restore_db as _restore_db

from netmon import config as cfgm
from netmon import db as dbm
from netmon import retention as retm


class RetentionH2Tests(unittest.TestCase):
    def setUp(self):
        self._db = _fresh_db()

    def tearDown(self):
        _restore_db(*self._db)

    def _old_ts(self, days):
        return time.time() - days * 86400

    def _seed_expired_flows(self, n, days=40):
        old = self._old_ts(days)
        conn = dbm._db()
        with dbm._lock:
            conn.executemany(
                "INSERT INTO flows (ts, src_ip, dst_ip, dst_port,"
                " proto, bytes, packets) VALUES (?, '10.0.0.1',"
                " '10.0.0.2', 80, 'tcp', 100, 1)",
                [(old + i * 0.001,) for i in range(n)])
            conn.commit()

    def _flow_count(self):
        return dbm.query("SELECT COUNT(*) FROM flows")[0][0]

    def _cfg(self, **retention_overrides):
        cfg = {s: dict(keys) for s, keys in cfgm.DEFAULTS.items()}
        cfg["retention"].update(retention_overrides)
        return cfg

    def test_one_pass_is_bounded_by_max_batches(self):
        # 350 expired flows, batch 100, at most 2 batches per table:
        # one pass deletes 200 and stops with 150 remaining.
        self._seed_expired_flows(350)
        counts, complete, remaining = retm.prune_once_detailed(
            batch=100, max_batches=2, max_seconds=300)
        self.assertEqual(counts.get("flows"), 200)
        self.assertFalse(complete)
        self.assertEqual(remaining.get("flows"), 150)
        self.assertEqual(self._flow_count(), 150)

    def test_next_pass_resumes_and_finishes(self):
        self._seed_expired_flows(350)
        retm.prune_once_detailed(batch=100, max_batches=2,
                                 max_seconds=300)
        counts, complete, remaining = retm.prune_once_detailed(
            batch=100, max_seconds=300)
        self.assertTrue(complete)
        self.assertEqual(remaining, {})
        self.assertEqual(counts.get("flows"), 150)
        self.assertEqual(self._flow_count(), 0)

    def test_partial_pass_does_not_stamp_last_run(self):
        # A partial scheduled pass must NOT stamp last-run, or the
        # backlog waits a full prune interval before resuming.
        self._seed_expired_flows(350)
        cfg = self._cfg(prune_batch=100, prune_max_batches=2,
                        prune_max_seconds=300)
        counts = retm.maybe_prune(cfg=cfg)
        self.assertIsNotNone(counts)
        self.assertEqual(counts.get("flows"), 200)
        ts, _ = retm.last_prune()
        self.assertIsNone(ts, "partial pass must not stamp last-run")
        # The next tick resumes with a full budget and finishes.
        cfg = self._cfg(prune_batch=100, prune_max_seconds=300)
        counts = retm.maybe_prune(cfg=cfg)
        self.assertEqual(counts.get("flows"), 150)
        self.assertEqual(self._flow_count(), 0)
        ts, _ = retm.last_prune()
        self.assertIsNotNone(ts, "complete pass stamps last-run")

    def test_wall_clock_budget_bounds_a_pass(self):
        # 20,000 expired flows at the 100-row minimum batch is 200
        # batches -- far more than a 0.02s budget allows, so one pass
        # must stop early with rows remaining, and quickly.
        self._seed_expired_flows(20000)
        t0 = time.monotonic()
        counts, complete, remaining = retm.prune_once_detailed(
            batch=100, max_seconds=0.02, max_batches=100000)
        elapsed = time.monotonic() - t0
        self.assertFalse(complete)
        self.assertGreater(remaining.get("flows", 0), 0)
        self.assertGreater(self._flow_count(), 0)
        self.assertLess(elapsed, 5.0,
                        "a bounded pass must return promptly")

    def test_small_backlog_completes_and_stamps(self):
        self._seed_expired_flows(2)
        counts = retm.prune_once()
        self.assertEqual(counts.get("flows"), 2)
        self.assertEqual(self._flow_count(), 0)
        ts, _ = retm.last_prune()
        self.assertIsNotNone(ts)

    def test_run_py_retention_step_carries_timeout(self):
        # The run.py half of the fix: the retention step must carry the
        # same one-interval deadline as ingest/nuclei/amass, so an
        # overrun detaches instead of wedging the loop.
        path = os.path.join(os.path.dirname(__file__), "..",
                            "netmon", "run.py")
        with open(path) as fh:
            tree = ast.parse(fh.read())
        found = False
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "safe_step"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == "retention"):
                kws = {kw.arg for kw in node.keywords}
                self.assertIn("timeout", kws,
                              "retention safe_step needs a timeout")
                found = True
        self.assertTrue(found, "no safe_step(\"retention\", ...) found")


if __name__ == "__main__":
    unittest.main()
