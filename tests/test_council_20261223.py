"""Council 2026-12-23 — robustness: total wall-clock deadline for the
IP-enrichment fetches (drip-feed hang).

ipintel._fetch used urlopen(timeout=5) + a single read(64KiB+1). The
timeout is per-socket-operation, so a host drip-feeding a byte every
<5s kept every read "in time" while the fetch blocked unbounded
(head reproduction: local drip server, still blocked after 9s).
threatintel._abuseipdb_check had the same shape (timeout=15, single
read(65536)). Both now read in chunks against a total deadline
(FETCH_DEADLINE_S / _ABUSEIPDB_DEADLINE_S), mirroring the 2026-12-20
H2 fix in threatintel._fetch_url. Failure paths are unchanged:
lookup_ip negative-caches a raised _fetch; _abuseipdb_check returns
None and does not spend budget.

All HTTP is mocked; no live network in tests.
"""
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ipintel
from netmon import threatintel as tim


class _DripResp:
    """read1 sleeps, then returns one byte — always 'in time' for a
    per-socket timeout, endless against a total deadline. (read1 is
    the faithful model: http.client read(n) would block inside one
    call until n bytes arrive, which is exactly the bug's shape.)"""

    def __init__(self, delay=0.2):
        self._delay = delay

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read1(self, size=-1):
        time.sleep(self._delay)
        return b"x"

    def read(self, size=-1):
        return self.read1(size)


class _BodyResp:
    """Advancing read over a fixed body (http.client semantics)."""

    def __init__(self, body):
        self._body = body
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._body) - self._pos
        data = self._body[self._pos:self._pos + size]
        self._pos += len(data)
        return data

    def read1(self, size=-1):
        return self.read(size)


class TestIpintelDeadline(unittest.TestCase):
    def test_drip_feed_raises_fast_past_deadline(self):
        with mock.patch.object(ipintel, "FETCH_DEADLINE_S", 0.5), \
                mock.patch.object(ipintel.urllib.request, "urlopen",
                                  return_value=_DripResp()):
            started = time.monotonic()
            with self.assertRaises(ValueError):
                ipintel._fetch("8.8.8.8")
            self.assertLess(time.monotonic() - started, 5.0)

    def test_normal_reply_still_parses(self):
        body = json.dumps({"country_name": "Netherlands",
                           "org": "Example BV"}).encode()
        with mock.patch.object(ipintel.urllib.request, "urlopen",
                               return_value=_BodyResp(body)):
            self.assertEqual(ipintel._fetch("8.8.8.8"),
                             {"country": "Netherlands",
                              "org": "Example BV"})

    def test_multi_chunk_reply_reassembled(self):
        body = json.dumps({"country_name": "X" * 40000,
                           "org": "Big Org"}).encode()
        self.assertGreater(len(body), ipintel._FETCH_CHUNK)
        with mock.patch.object(ipintel.urllib.request, "urlopen",
                               return_value=_BodyResp(body)):
            intel = ipintel._fetch("8.8.8.8")
        self.assertEqual(intel["org"], "Big Org")
        self.assertEqual(len(intel["country"]), 40000)

    def test_over_cap_reply_still_dropped(self):
        body = b"x" * (ipintel.MAX_RESPONSE_BYTES + 100)
        with mock.patch.object(ipintel.urllib.request, "urlopen",
                               return_value=_BodyResp(body)):
            self.assertEqual(ipintel._fetch("8.8.8.8"), {})


class TestAbuseipdbDeadline(unittest.TestCase):
    def _meta_store(self):
        store = {}
        return (store,
                lambda k: store.get(k),
                lambda k, v: store.__setitem__(k, v))

    def test_drip_feed_returns_none_fast_and_spends_no_budget(self):
        store, get_meta, set_meta = self._meta_store()
        with mock.patch.dict(os.environ,
                             {"ABUSEIPDB_API_KEY": "test-key"}), \
                mock.patch.object(tim, "_ABUSEIPDB_DEADLINE_S", 0.5), \
                mock.patch.object(tim.dbm, "get_meta", side_effect=get_meta), \
                mock.patch.object(tim.dbm, "set_meta", side_effect=set_meta), \
                mock.patch.object(tim, "urlopen",
                                  return_value=_DripResp()):
            started = time.monotonic()
            self.assertIsNone(tim._abuseipdb_check("203.0.113.7"))
            self.assertLess(time.monotonic() - started, 5.0)
        self.assertFalse(any("used" in k for k in store))

    def test_normal_reply_still_parses(self):
        store, get_meta, set_meta = self._meta_store()
        payload = {"data": {"abuseConfidenceScore": 42,
                            "countryName": "Nowhere", "isp": "ISP"}}
        body = json.dumps(payload).encode()
        with mock.patch.dict(os.environ,
                             {"ABUSEIPDB_API_KEY": "test-key"}), \
                mock.patch.object(tim.dbm, "get_meta", side_effect=get_meta), \
                mock.patch.object(tim.dbm, "set_meta", side_effect=set_meta), \
                mock.patch.object(tim, "urlopen",
                                  return_value=_BodyResp(body)):
            got = tim._abuseipdb_check("203.0.113.7")
        self.assertEqual(got["score"], 42)
        self.assertEqual(got["country"], "Nowhere")


if __name__ == "__main__":
    unittest.main()
