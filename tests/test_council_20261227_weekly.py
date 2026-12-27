"""Weekly council review 2026-12-27 -- robustness batch.

ROB-7: config.load_cached() keyed on mtime only; a timestamp-
preserving replacement was served stale forever. Now keyed on
(mtime_ns, size, inode, ctime_ns).

ROB-R2: watchdog.ping_once() trusted the ping return code alone;
Windows ping returns 0 for "Destination host unreachable" replies
from the local stack, so dead targets read as up. The output must
now show a real echo reply.

ROB-R5: threatintel.reverse_dns() leaked its semaphore slot (and
raised to the dashboard caller) when Thread.start() failed. It now
releases, negative-caches, and returns "".
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from netmon import config as cfgm
from netmon import threatintel as tim
from netmon import watchdog as wdm


class TestConfigStatKey(unittest.TestCase):
    def setUp(self):
        self._saved = {k: v for k, v in os.environ.items()
                       if k.startswith("BRUTEDASH_")}
        for k in list(os.environ):
            if k.startswith("BRUTEDASH_"):
                del os.environ[k]
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "config.yaml"
        cfgm._CACHE.clear()

    def tearDown(self):
        os.environ.update(self._saved)
        cfgm._CACHE.clear()
        self._tmp.cleanup()

    def _write_preserving_mtime(self, text):
        st = self.path.stat()
        self.path.write_text(text)
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns))

    def test_preserved_mtime_different_size_reread(self):
        self.path.write_text("dashboard:\n  port: 5001\n")
        first = cfgm.load_cached(self.path)
        self._write_preserving_mtime("dashboard:\n  port: 50012\n")
        second = cfgm.load_cached(self.path)
        self.assertIsNot(second, first)
        self.assertEqual(cfgm.get(second, "dashboard.port"), 50012)

    def test_preserved_mtime_same_size_new_inode_reread(self):
        self.path.write_text("dashboard:\n  port: 5001\n")
        first = cfgm.load_cached(self.path)
        st = self.path.stat()
        other = Path(self._tmp.name) / "replacement.yaml"
        other.write_text("dashboard:\n  port: 5002\n")  # same length
        os.utime(other, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(other, self.path)
        second = cfgm.load_cached(self.path)
        self.assertIsNot(second, first)
        self.assertEqual(cfgm.get(second, "dashboard.port"), 5002)

    def test_unchanged_file_still_cached(self):
        self.path.write_text("dashboard:\n  port: 5001\n")
        first = cfgm.load_cached(self.path)
        self.assertIs(cfgm.load_cached(self.path), first)


class _PingResult:
    def __init__(self, returncode, stdout):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = b""


class TestPingVerdict(unittest.TestCase):
    def _ping(self, result, windows):
        with mock.patch.object(wdm, "_IS_WINDOWS", windows), \
                mock.patch.object(wdm.subprocess, "run",
                                  return_value=result):
            return wdm.ping_once("192.0.2.1")

    def test_windows_unreachable_reply_is_down(self):
        r = _PingResult(0, b"Reply from 192.0.2.2: Destination host unreachable.")
        self.assertFalse(self._ping(r, True))

    def test_windows_real_reply_is_up(self):
        r = _PingResult(0, b"Reply from 192.0.2.1: bytes=32 time<1ms TTL=128")
        self.assertTrue(self._ping(r, True))

    def test_windows_timed_out_is_down(self):
        r = _PingResult(0, b"Request timed out.")
        self.assertFalse(self._ping(r, True))

    def test_posix_unreachable_is_down(self):
        r = _PingResult(0, b"From 192.0.2.2 icmp_seq=1 Destination Host Unreachable")
        self.assertFalse(self._ping(r, False))

    def test_posix_real_reply_is_up(self):
        r = _PingResult(0, b"64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.5 ms")
        self.assertTrue(self._ping(r, False))

    def test_nonzero_returncode_is_down(self):
        r = _PingResult(1, b"64 bytes from 192.0.2.1: ttl=64")
        self.assertFalse(self._ping(r, False))


class _ExplodingThread:
    def __init__(self, *a, **kw):
        pass

    def start(self):
        raise RuntimeError("can't start new thread")


class TestReverseDnsStartFailure(unittest.TestCase):
    def test_start_failure_releases_slot_and_returns_empty(self):
        with mock.patch.object(tim.dbm, "get_meta", return_value=None), \
                mock.patch.object(tim.dbm, "set_meta") as set_meta, \
                mock.patch.object(tim.threading, "Thread", _ExplodingThread):
            self.assertEqual(tim.reverse_dns("203.0.113.9"), "")
        self.assertTrue(set_meta.called)
        # All slots are free again: the failed start leaked none.
        acquired = [tim._rdns_slots.acquire(blocking=False)
                    for _ in range(tim._RDNS_MAX_INFLIGHT)]
        try:
            self.assertTrue(all(acquired))
        finally:
            for ok in acquired:
                if ok:
                    tim._rdns_slots.release()


if __name__ == "__main__":
    unittest.main()
