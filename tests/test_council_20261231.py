"""Robustness R8 (2026-12-27 weekly council review, shipped 2026-12-31):
descending host-event reads carry an id tiebreaker.

Before the fix host_events_since(ascending=False) ordered by
"ts DESC" only. Host events have second-granularity timestamps, so
many rows share one ts; SQLite leaves the order of equal-ts rows
unspecified, which made the dashboard's newest-first LIMIT/OFFSET
paging able to repeat or skip rows across pages and broke the
invariant that descending is the exact reverse of the ascending
(ts, id) cursor order (ROB-R1, 2026-12-28).
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import ScratchDbTestCase
from netmon import db as dbm


def _ev(ts, n):
    detail = json.dumps({"summary": f"e{n}", "fields": {}})
    return (ts, "eventlog", "4625", "HOST1", "u", detail)


class TestDescendingTiebreaker(ScratchDbTestCase):
    def _seed(self):
        base = time.time() - 1000
        # Two ts groups: 5 rows at base, 3 rows at base+10.
        dbm.insert_host_events([_ev(base, i) for i in range(5)])
        dbm.insert_host_events([_ev(base + 10, i) for i in range(3)])
        return base

    def test_descending_ids_strictly_descending_within_equal_ts(self):
        base = self._seed()
        rows = dbm.host_events_since(base - 1)
        self.assertEqual(len(rows), 8)
        ids = [r["id"] for r in rows]
        self.assertEqual(ids, sorted(ids, reverse=True))

    def test_descending_is_exact_reverse_of_ascending(self):
        base = self._seed()
        asc = [r["id"] for r in
               dbm.host_events_since(base - 1, ascending=True)]
        desc = [r["id"] for r in dbm.host_events_since(base - 1)]
        self.assertEqual(desc, list(reversed(asc)))

    def test_descending_paging_yields_each_row_exactly_once(self):
        base = self._seed()
        seen = []
        for offset in (0, 3, 6):
            page = dbm.host_events_since(base - 1, limit=3,
                                         offset=offset)
            seen.extend(r["id"] for r in page)
        self.assertEqual(len(seen), 8)
        self.assertEqual(len(set(seen)), 8)

    def test_descending_order_string_carries_id_tiebreaker(self):
        # SQLite happens to return rowid order for a plain table scan,
        # so behaviour alone cannot prove the tiebreaker is in the SQL;
        # pin the ORDER BY strings themselves (wiring check).
        src = open(os.path.join(os.path.dirname(__file__), "..",
                                "netmon", "db.py")).read()
        self.assertIn('"ts DESC, id DESC"', src)
        self.assertIn('"ts ASC, id ASC"', src)

    def test_descending_default_is_newest_first(self):
        base = self._seed()
        rows = dbm.host_events_since(base - 1)
        self.assertEqual(rows[0]["ts"], base + 10)
        self.assertEqual(rows[-1]["ts"], base)


if __name__ == "__main__":
    unittest.main()
