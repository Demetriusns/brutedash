"""Tests for the ROB-6 XML ingest skip key (council review 2026-12-27).

run_ingest() used to skip a Windows event XML export solely on its
mtime. A re-export/copy that preserves timestamps (robocopy, cp -p,
archive extraction) under the same name matched on mtime and was
skipped forever -- the replacement's newer events were never ingested.
The skip now requires mtime AND size AND inode to match the stored
state (a stored None from a pre-migration row counts as a match for
that field), and re-parsing stays incremental via since_ts, so an
unchanged export re-parsed inserts nothing.
Run: python -m unittest discover -s tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from helpers import ScratchDbTestCase, scratch_dir
from netmon import db as dbm
from netmon import ingest as ingm


def _event(sec, user):
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><EventID>4625</EventID>"
        f'<TimeCreated SystemTime="2026-10-03T14:00:{sec:02d}Z"/>'
        "<Computer>PC-01</Computer><Channel>Security</Channel></System>"
        "<EventData>"
        f'<Data Name="TargetUserName">{user}</Data>'
        '<Data Name="IpAddress">203.0.113.9</Data>'
        '<Data Name="LogonType">3</Data>'
        "</EventData></Event>\n")


def _doc(*specs):
    return "<Events>\n" + "".join(_event(s, u) for s, u in specs) \
        + "</Events>\n"


class TestXmlSkipKey(ScratchDbTestCase):
    def setUp(self):
        super().setUp()
        self._old_watch = ingm.watch_dir

    def tearDown(self):
        ingm.watch_dir = self._old_watch
        super().tearDown()

    def _run_in(self, d):
        ingm.watch_dir = lambda: d  # noqa: E731
        return ingm.run_ingest()

    @staticmethod
    def _write(path, body):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)

    def test_replaced_export_preserved_mtime_is_reparsed(self):
        with scratch_dir() as d:
            path = os.path.join(d, "security.xml")
            self._write(path, _doc((1, "alice")))
            s1 = self._run_in(d)
            self.assertEqual(s1["events"], 1)
            st = os.stat(path)
            # Wholesale replacement: new inode, extra NEWER event,
            # different size, mtime restored exactly.
            os.unlink(path)
            self._write(path, _doc((1, "alice"), (2, "bob")))
            os.utime(path, (st.st_atime, st.st_mtime))
            self.assertNotEqual(os.stat(path).st_ino, st.st_ino)
            self.assertEqual(os.path.getmtime(path), st.st_mtime)
            s2 = self._run_in(d)
            self.assertEqual(s2["events"], 1,
                             "replaced export was skipped on mtime alone")
            # And it settles: a third pass over the now-recorded file
            # ingests nothing more.
            s3 = self._run_in(d)
            self.assertEqual(s3["events"], 0)

    def test_same_size_replacement_new_inode_is_reparsed(self):
        # Size and mtime both preserved; only the inode differs.
        with scratch_dir() as d:
            path = os.path.join(d, "security.xml")
            self._write(path, _doc((1, "alice")))
            self._run_in(d)
            st = os.stat(path)
            os.unlink(path)
            self._write(path, _doc((2, "carol")))  # same length body
            self.assertEqual(os.path.getsize(path), st.st_size)
            os.utime(path, (st.st_atime, st.st_mtime))
            s2 = self._run_in(d)
            self.assertEqual(s2["events"], 1,
                             "same-size replacement was skipped")

    def test_unchanged_export_still_skipped(self):
        with scratch_dir() as d:
            path = os.path.join(d, "security.xml")
            self._write(path, _doc((1, "alice"), (2, "bob")))
            s1 = self._run_in(d)
            self.assertEqual(s1["events"], 2)
            s2 = self._run_in(d)
            self.assertEqual(s2["events"], 0)
            rows = dbm.query(
                "SELECT COUNT(*) FROM host_events WHERE source='eventlog'")
            self.assertEqual(rows[0][0], 2)

    def test_inplace_append_reparsed_incrementally(self):
        with scratch_dir() as d:
            path = os.path.join(d, "security.xml")
            self._write(path, _doc((1, "alice")))
            self._run_in(d)
            # Append-style rewrite in place: same inode, new tail event.
            self._write(path, _doc((1, "alice"), (5, "dave")))
            s2 = self._run_in(d)
            self.assertEqual(s2["events"], 1,
                             "in-place update was not picked up")
            rows = dbm.query(
                "SELECT COUNT(*) FROM host_events WHERE source='eventlog'")
            self.assertEqual(rows[0][0], 2,
                             "re-parse duplicated the older event")


class TestIngestStateSize(ScratchDbTestCase):
    def test_size_round_trip(self):
        dbm.ingest_state_set("/x.xml", 1.5, 0, 42, 1234)
        state = dbm.ingest_state_get("/x.xml")
        self.assertEqual(state["size"], 1234)
        self.assertEqual(state["inode"], 42)

    def test_legacy_set_without_size(self):
        dbm.ingest_state_set("/y.log", 2.5, 10, 7)
        state = dbm.ingest_state_get("/y.log")
        self.assertIsNone(state["size"])
        self.assertEqual(state["inode"], 7)


if __name__ == "__main__":
    unittest.main()
