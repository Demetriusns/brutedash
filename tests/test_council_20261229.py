"""Tests for ROB-R3: XML ingest must not stamp a failed parse "done".

Weekly council review 2026-12-27, ROB-R3 (Medium): run_ingest's XML
branch called ingest_state_set unconditionally after
stream_security_xml, so a file-level parse/open failure (a transient
Windows sharing violation, a mid-stream corruption) wrote the full
ROB-6 skip key (mtime+size+inode) and the next pass skipped the file
forever -- its remaining events were lost unrecoverably.

Fix (council 2026-12-29: repair APPLY + research ADAPT = quorum): a
private report helper distinguishes file-level failure (ParseError /
OSError) from per-event skips and from the permanent entity rejection.
On failure run_ingest records the failure and does NOT stamp; the next
pass retries (safe: since_ts=_xml_max_ts keeps the retry incremental).
The ADAPT adaptation: after 3 consecutive failures, retries back off
for an hour so a permanently corrupt export is not re-parsed at full
cost on every pass. Run: python -m unittest discover -s tests -v
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import ScratchDbTestCase, scratch_dir
from netmon import db as dbm
from netmon import ingest as ingm
from test_ingest_xml_stream import _doc, _event, _write_xml


class ReportHelperTests(unittest.TestCase):
    def test_corrupt_file_reports_failed(self):
        path = _write_xml("<Events><broken")
        try:
            count, skipped, failed = ingm._stream_security_xml_report(
                path, emit=lambda b: None)
            self.assertEqual((count, skipped), (0, 1))
            self.assertTrue(failed)
        finally:
            os.unlink(path)

    def test_valid_file_with_bad_event_not_failed(self):
        bad = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/'
               'events/event"><System><TimeCreated '
               'SystemTime="2026-10-03T14:00:00Z"/></System></Event>\n')
        path = _write_xml("<Events>\n" + _event(0) + bad + "</Events>\n")
        try:
            count, skipped, failed = ingm._stream_security_xml_report(
                path, emit=lambda b: None)
            self.assertEqual(count, 1)
            self.assertEqual(skipped, 1)  # per-event skip only
            self.assertFalse(failed)
        finally:
            os.unlink(path)

    def test_entity_rejection_not_failed(self):
        lol = ('<?xml version="1.0"?><!DOCTYPE Events [<!ENTITY x "y">]>'
               "<Events>" + _event(0) + "</Events>")
        path = _write_xml(lol)
        try:
            self.assertEqual(
                ingm._stream_security_xml_report(path,
                                                 emit=lambda b: None),
                (0, 1, False))
        finally:
            os.unlink(path)

    def test_public_wrapper_shape_unchanged(self):
        path = _write_xml("<Events><broken")
        try:
            self.assertEqual(ingm.stream_security_xml(
                path, emit=lambda b: None), (0, 1))
        finally:
            os.unlink(path)


class RunIngestRobR3Tests(ScratchDbTestCase):
    def setUp(self):
        super().setUp()
        self._old_watch = ingm.watch_dir

    def tearDown(self):
        ingm.watch_dir = self._old_watch
        super().tearDown()

    def _run_in(self, d):
        ingm.watch_dir = lambda: d  # noqa: E731
        return ingm.run_ingest()

    def test_failed_parse_leaves_no_stamp_and_retry_ingests(self):
        with scratch_dir() as d:
            path = os.path.join(d, "sec.xml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("<Events><broken")
            s1 = self._run_in(d)
            self.assertEqual(s1["events"], 0)
            self.assertEqual(s1["files_skipped"], 1)
            self.assertIsNone(dbm.ingest_state_get(path),
                              "failed parse was stamped done (ROB-R3)")
            # Repair the export in place; the next pass must ingest it.
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(_doc(3))
            s2 = self._run_in(d)
            self.assertEqual(s2["events"], 3)
            self.assertIsNotNone(dbm.ingest_state_get(path))
            # And the pass after that skips it as unchanged, as before.
            self.assertEqual(self._run_in(d)["events"], 0)

    def test_entity_rejected_file_still_stamps(self):
        with scratch_dir() as d:
            path = os.path.join(d, "evil.xml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('<?xml version="1.0"?>'
                         '<!DOCTYPE Events [<!ENTITY x "y">]>'
                         "<Events>" + _event(0) + "</Events>")
            s1 = self._run_in(d)
            self.assertEqual(s1["events"], 0)
            self.assertIsNotNone(dbm.ingest_state_get(path),
                                 "permanent entity rejection should stamp")

    def test_backoff_after_repeated_failures(self):
        with scratch_dir() as d:
            path = os.path.join(d, "sec.xml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("<Events><broken")
            for _ in range(ingm.XML_FAIL_BACKOFF_AFTER):
                self._run_in(d)
            count, _ts = ingm._xml_fail_state(path)
            self.assertEqual(count, ingm.XML_FAIL_BACKOFF_AFTER)
            self.assertTrue(ingm._xml_fail_backed_off(path))
            # A backed-off pass does not record another failure (the
            # count must not grow while no parse is attempted).
            self._run_in(d)
            self.assertEqual(ingm._xml_fail_state(path)[0], count)
            # Once the window has elapsed the file is retried again.
            dbm.set_meta(ingm._xml_fail_key(path),
                         f"{count}:{time.time() - ingm.XML_FAIL_BACKOFF_SECONDS - 1}")
            self.assertFalse(ingm._xml_fail_backed_off(path))


if __name__ == "__main__":
    unittest.main()
