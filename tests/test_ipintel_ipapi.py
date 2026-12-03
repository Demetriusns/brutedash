"""Tests for the 2026-12-03 ipintel provider switch: ip-api.com
(plaintext HTTP) -> ipapi.co (free HTTPS), owner-approved Option B of
the 2026-10-20 Tier 2 proposal.

Covered here (the 64KB read cap itself stays covered by
test_security_20261020.TestIpIntelFetchCap):
- _fetch targets the ipapi.co HTTPS URL.
- _fetch maps the ipapi.co schema (country_name, org) and returns NO
  proxy/hosting keys -- ipapi.co does not provide those flags, and an
  absent flag must never be invented as False.
- _fetch treats an in-band ipapi.co error payload as failure ({}).
- describe() renders no flag suffix for flagless intel, and still
  renders flags for pre-switch dicts that carry them.
- lookup_ip caches a flagless result with NULL flag columns and the
  cached read returns the dict without proxy/hosting keys.

All HTTP is mocked; no live network in tests.

Run: python -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ipintel


class _FakeResp:
    def __init__(self, body):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        if size is None or size < 0:
            return self._body
        return self._body[:size]


def _fetch_with(body, ip="8.8.8.8"):
    resp = _FakeResp(body)
    with mock.patch.object(ipintel.urllib.request, "urlopen",
                           return_value=resp) as m:
        result = ipintel._fetch(ip)
    return result, m


class TestIpapiFetch(unittest.TestCase):
    def test_fetch_uses_ipapi_https_url(self):
        body = json.dumps({"country_name": "United States",
                           "org": "Example ISP"}).encode()
        _, m = _fetch_with(body)
        req = m.call_args[0][0]
        self.assertEqual(req.full_url, "https://ipapi.co/8.8.8.8/json/")

    def test_fetch_maps_schema_without_flags(self):
        body = json.dumps({
            "ip": "8.8.8.8", "country_name": "Netherlands",
            "country_code": "NL", "org": "Example Hosting BV",
            "asn": "AS0000",
        }).encode()
        intel, _ = _fetch_with(body)
        self.assertEqual(intel, {"country": "Netherlands",
                                 "org": "Example Hosting BV"})

    def test_fetch_missing_fields_default_unknown(self):
        intel, _ = _fetch_with(json.dumps({"ip": "8.8.8.8"}).encode())
        self.assertEqual(intel, {"country": "unknown", "org": "unknown"})

    def test_fetch_error_payload_returns_empty(self):
        body = json.dumps({"error": True,
                           "reason": "Reserved IP Address"}).encode()
        intel, _ = _fetch_with(body, ip="192.168.0.1")
        self.assertEqual(intel, {})


class TestDescribeFlags(unittest.TestCase):
    def test_describe_without_flags_has_no_suffix(self):
        intel = {"country": "United States", "org": "Example ISP"}
        self.assertEqual(ipintel.describe(intel),
                         "United States, Example ISP")

    def test_describe_with_flags_still_renders(self):
        # Pre-switch (ip-api) dicts and their cache rows carry real
        # flags; describe must keep rendering them.
        intel = {"country": "United States", "org": "Example ISP",
                 "hosting": True, "proxy": True}
        self.assertEqual(
            ipintel.describe(intel),
            "United States, Example ISP (hosting provider, known proxy)")


class TestFlaglessCacheRoundTrip(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_db_path = ipintel.DB_PATH
        ipintel.DB_PATH = os.path.join(self._tmp.name, "detections.db")

    def tearDown(self):
        ipintel.DB_PATH = self._old_db_path
        self._tmp.cleanup()

    def test_flagless_result_cached_without_flag_keys(self):
        calls = []

        def fake_fetch(ip):
            calls.append(ip)
            return {"country": "United States", "org": "Example ISP"}

        with mock.patch.object(ipintel, "_fetch", side_effect=fake_fetch):
            first = ipintel.lookup_ip("203.0.113.7")
            second = ipintel.lookup_ip("203.0.113.7")
        self.assertEqual(first, {"country": "United States",
                                 "org": "Example ISP"})
        self.assertEqual(second, first)
        self.assertNotIn("proxy", second)
        self.assertNotIn("hosting", second)
        # Second lookup served from cache, not a refetch.
        self.assertEqual(len(calls), 1)

    def test_legacy_cached_flags_still_surface(self):
        # A row cached by the old ip-api provider holds real 0/1 flags;
        # the read path must keep returning them until TTL expiry.
        conn = ipintel._db()
        import time
        conn.execute(
            "INSERT OR REPLACE INTO ip_intel "
            "(ip, country, org, proxy, hosting, fetched_at) "
            "VALUES (?,?,?,?,?,?)",
            ("203.0.113.8", "Germany", "Legacy ISP", 1, 0, time.time()))
        conn.commit()
        conn.close()
        with mock.patch.object(
                ipintel, "_fetch",
                side_effect=AssertionError("must not refetch")):
            intel = ipintel.lookup_ip("203.0.113.8")
        self.assertEqual(intel["country"], "Germany")
        self.assertTrue(intel["proxy"])
        self.assertFalse(intel["hosting"])


if __name__ == "__main__":
    unittest.main()
