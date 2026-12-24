"""Council 2026-12-24 — robustness: threatintel._fetch_url read1 fix.

_fetch_url had a total deadline (FETCH_DEADLINE_S, 2026-12-20) but read
the body with resp.read(65536). http.client read(n) blocks until n
bytes or EOF, so the deadline check between loop iterations could
never fire while one read accumulated a slow drip (1 byte every
<FETCH_TIMEOUT_S keeps every socket op "in time"). This was the shape
fixed 2026-12-23 in ipintel._fetch and threatintel._abuseipdb_check;
the 2026-12-23 DEVLOG explicitly left _fetch_url for a future run.

Now: read1 (one raw socket read per call; only an empty return is
EOF), deadline checked at the top of every iteration, plain-read
fallback for response objects without read1. Failure path unchanged:
a deadline breach raises the same ValueError, and refresh_feeds keeps
the old rows on any exception.

Council: repair APPLY + innovation APPLY = quorum (run-2026-12-24-
robust-fetchurl-read1*). Research REJECTed claiming urlopen responses
lack read1; the head refuted that against source: a live local-server
check shows urlopen returns http.client.HTTPResponse, which defines
read1 (partial return after one syscall, b"" at EOF).

All HTTP is mocked; no live network in tests.
"""
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import threatintel as tim

_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"


class _DripResp:
    """read1 sleeps, then returns one byte — always 'in time' for a
    per-socket timeout, endless against a total deadline."""

    def __init__(self, delay=0.2):
        self._delay = delay

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return _URL

    def read1(self, size=-1):
        time.sleep(self._delay)
        return b"x"

    def read(self, size=-1):
        return self.read1(size)


class _Read1OnlyResp:
    """Serves a fixed body through read1 in small slices. Plain read
    is a trap: if the code used it, the test fails loudly."""

    def __init__(self, body, slice_n=7):
        self._body = body
        self._pos = 0
        self._slice = slice_n

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return _URL

    def read1(self, size=-1):
        n = self._slice if size is None or size < 0 else min(size,
                                                             self._slice)
        data = self._body[self._pos:self._pos + n]
        self._pos += len(data)
        return data

    def read(self, size=-1):
        raise AssertionError("plain read() used despite read1 present")


class _NoRead1Resp:
    """No read1 attribute at all (getattr fallback): advancing plain
    read over a fixed body, empty at EOF."""

    def __init__(self, body):
        self._body = body
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return _URL

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._body) - self._pos
        data = self._body[self._pos:self._pos + size]
        self._pos += len(data)
        return data


class _BigRead1Resp(_Read1OnlyResp):
    def __init__(self):
        super().__init__(b"", slice_n=70000)

    def read1(self, size=-1):
        return b"x" * 70000


class TestFetchUrlRead1(unittest.TestCase):
    def test_drip_feed_raises_fast_past_deadline(self):
        with mock.patch.object(tim, "FETCH_DEADLINE_S", 0.5), \
                mock.patch.object(tim, "urlopen",
                                  return_value=_DripResp()):
            started = time.monotonic()
            with self.assertRaises(ValueError):
                tim._fetch_url(_URL)
            self.assertLess(time.monotonic() - started, 5.0)

    def test_read1_multi_chunk_reassembles(self):
        body = ("127.0.0.1 a.example.com\n" * 50).encode()
        with mock.patch.object(tim, "urlopen",
                               return_value=_Read1OnlyResp(body)):
            self.assertEqual(tim._fetch_url(_URL), body.decode())

    def test_fallback_without_read1_reassembles(self):
        body = b"203.0.113.7\n198.51.100.9\n"
        resp = _NoRead1Resp(body)
        self.assertFalse(hasattr(resp, "read1"))
        with mock.patch.object(tim, "urlopen", return_value=resp):
            self.assertEqual(tim._fetch_url(_URL), body.decode())

    def test_size_cap_still_raises_via_read1(self):
        with mock.patch.object(tim, "urlopen",
                               return_value=_BigRead1Resp()), \
                mock.patch.object(tim, "MAX_FEED_BYTES", 1000):
            with self.assertRaises(ValueError):
                tim._fetch_url(_URL)


if __name__ == "__main__":
    unittest.main()
