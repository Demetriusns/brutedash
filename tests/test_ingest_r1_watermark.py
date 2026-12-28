"""Robustness R1 (2026-12-28 council review): ingest rule watermarks
are (ts, id) cursors, so a host event stored by a later ingest pass
whose ts EQUALS the watermark ts is still evaluated.

Before the fix the watermark was ts-only and host_events_since used
`ts > watermark`: a same-timestamp event that arrived after the rule
had already stamped that ts (a second log file exported later, a
delayed collector) was excluded forever -- no rule ever saw it.
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import ScratchDbTestCase
from netmon import db as dbm
from netmon import ingest as ingm


def _ev(ts, event_id, fields, source="eventlog", computer="HOST1"):
    detail = json.dumps({"summary": "x", "fields": fields})
    return (ts, source, event_id, computer, "u", detail)


def _logon(ts, ip):
    return _ev(ts, "4625", {"IpAddress": ip, "TargetUserName": "victim",
                            "LogonType": "3"})


class TestWatermarkParsing(ScratchDbTestCase):
    def test_legacy_float_meta_parses_as_ts_zero(self):
        dbm.set_meta("ingest_correlate_4625_ts", "1234.5")
        self.assertEqual(ingm._watermark("ingest_correlate_4625_ts"),
                         (1234.5, 0))

    def test_new_meta_parses_pair(self):
        dbm.set_meta("ingest_correlate_4625_ts", "1234.5:77")
        self.assertEqual(ingm._watermark("ingest_correlate_4625_ts"),
                         (1234.5, 77))

    def test_missing_and_garbage_meta_read_as_origin(self):
        self.assertEqual(ingm._watermark("ingest_correlate_4625_ts"),
                         (0, 0))
        dbm.set_meta("ingest_correlate_4625_ts", "not-a-cursor")
        self.assertEqual(ingm._watermark("ingest_correlate_4625_ts"),
                         (0, 0))


class TestCompositePredicate(ScratchDbTestCase):
    def test_since_id_returns_same_ts_rows_past_cursor_only(self):
        base = time.time() - 1000
        dbm.insert_host_events([_logon(base, "-") for _ in range(3)])
        rows = dbm.host_events_since(base - 1, ascending=True)
        self.assertEqual(len(rows), 3)
        cursor_id = rows[0]["id"]
        rest = dbm.host_events_since(base, ascending=True,
                                     since_id=cursor_id)
        self.assertEqual([r["id"] for r in rest],
                         [rows[1]["id"], rows[2]["id"]])
        # Ts-only callers are unchanged: ts > base returns nothing.
        self.assertEqual(dbm.host_events_since(base, ascending=True), [])


class TestLateSameTsEvent(ScratchDbTestCase):
    def test_late_same_ts_burst_is_evaluated_next_pass(self):
        base = time.time() - 100000
        # Pass 1: one quiet event at ts=base; the rule stamps (base, id).
        dbm.insert_host_events([_logon(base, "-")])
        self.assertEqual(ingm.check_failed_logons(), 0)
        ts_part, id_part = ingm._watermark("ingest_correlate_4625_ts")
        self.assertEqual(ts_part, base)
        self.assertGreater(id_part, 0)
        # A later ingest pass stores a 6-event burst at the SAME ts.
        # Ts-only watermarking skipped these forever (ts > base fails).
        dbm.insert_host_events(
            [_logon(base, "203.0.113.9") for _ in range(6)])
        self.assertEqual(ingm.check_failed_logons(), 1)

    def test_processed_same_ts_events_are_not_reprocessed(self):
        base = time.time() - 100000
        dbm.insert_host_events(
            [_ev(base, "7045", {"ServiceName": "SvcOne",
                                "ImagePath": "C:\\a\\a.exe"})])
        self.assertEqual(ingm.check_new_services(), 1)
        # Second pass with nothing new: no re-evaluation, no re-alert,
        # and the cursor does not move.
        before = dbm.get_meta("ingest_correlate_7045_ts")
        self.assertEqual(ingm.check_new_services(), 0)
        self.assertEqual(dbm.get_meta("ingest_correlate_7045_ts"), before)

    def test_legacy_watermark_reevaluates_boundary_once_quietly(self):
        # Simulate a pre-upgrade DB: events already in the table and a
        # legacy float watermark stamped at their ts (as the old code
        # wrote it after processing them). The first post-upgrade pass
        # re-reads the boundary group (id > 0), but first_seen dedup
        # keeps it alert-free, and the cursor upgrades to "ts:id".
        base = time.time() - 100000
        dbm.insert_host_events(
            [_ev(base, "7045", {"ServiceName": "SvcOld",
                                "ImagePath": "C:\\b\\b.exe"})])
        dbm.note_first_seen("win_service", "SvcOld", base)
        dbm.set_meta("ingest_correlate_7045_ts", str(base))
        self.assertEqual(ingm.check_new_services(), 0)
        ts_part, id_part = ingm._watermark("ingest_correlate_7045_ts")
        self.assertEqual(ts_part, base)
        self.assertGreater(id_part, 0)


if __name__ == "__main__":
    unittest.main()
