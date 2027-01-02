"""Council review 2027-01-02 -- ROB-R4: lan_subnet VPN pick, residual.

The 2026-12-22 fix restricted lan_subnet() candidates to RFC1918
and picked the numerically smallest deterministically, which killed
the CGNAT/link-local mispick. The 2026-12-27 weekly robustness
verdict (ROB-R4, Medium) flagged the residual: a VPN tunnel address
is often itself RFC1918 and smaller than the LAN -- OpenVPN's
10.8.0.2 beats a 192.168.1.50 LAN -- so the VPN /24 still won, and
address ordering carries no routing information.

Fix: prefer the machine's primary IPv4 (the source the OS picks
for the default route, via the UDP-connect probe get_local_ips()
already performed, now factored out as _primary_ipv4()) when it is
itself an RFC1918 candidate; otherwise keep the deterministic
smallest-RFC1918 fallback, and None when no candidate exists. When
the primary pick disagrees with the smallest candidate, the pick is
logged so a mispick is observable. Honest limit: a full-tunnel VPN
that owns the default route is indistinguishable via stdlib
sockets; NETMON_LAN_SUBNET remains the override.

Run: python -m unittest discover -s tests -v
"""
import ipaddress
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import capture as capm


def _subnet_for(ips, primary):
    with mock.patch.object(capm, "get_local_ips", return_value=set(ips)):
        with mock.patch.object(capm, "_primary_ipv4",
                               return_value=primary):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NETMON_LAN_SUBNET", None)
                return capm.lan_subnet()


class LanSubnetPrimaryPickTests(unittest.TestCase):
    def test_primary_lan_beats_smaller_vpn_candidate(self):
        # The ROB-R4 repro: OpenVPN 10.8.0.2 is RFC1918 and smaller
        # than the LAN, but the default route leaves via the LAN.
        got = _subnet_for({"127.0.0.1", "10.8.0.2", "192.168.1.50"},
                          primary="192.168.1.50")
        self.assertEqual(got, ipaddress.ip_network("192.168.1.0/24"))

    def test_primary_pick_is_logged_when_it_overrides(self):
        with mock.patch.object(capm, "_log") as log:
            _subnet_for({"10.8.0.2", "192.168.1.50"},
                        primary="192.168.1.50")
        self.assertEqual(log.call_count, 1)
        self.assertIn("192.168.1.50", log.call_args[0][0])
        self.assertIn("NETMON_LAN_SUBNET", log.call_args[0][0])

    def test_no_log_when_primary_agrees_with_smallest(self):
        with mock.patch.object(capm, "_log") as log:
            got = _subnet_for({"10.0.0.7", "192.168.1.50"},
                              primary="10.0.0.7")
        self.assertEqual(got, ipaddress.ip_network("10.0.0.0/24"))
        log.assert_not_called()

    def test_primary_not_a_candidate_falls_back_to_smallest(self):
        # Primary is a public/CGNAT address (or the VPN under a full
        # tunnel whose address is not among the hostname addresses):
        # it is not an RFC1918 candidate, so the fallback decides.
        got = _subnet_for({"192.168.1.50", "10.0.0.7"},
                          primary="100.75.100.96")
        self.assertEqual(got, ipaddress.ip_network("10.0.0.0/24"))

    def test_primary_unknown_falls_back_to_smallest(self):
        got = _subnet_for({"192.168.1.50", "172.16.3.4"}, primary=None)
        self.assertEqual(got, ipaddress.ip_network("172.16.3.0/24"))

    def test_unparseable_primary_falls_back(self):
        got = _subnet_for({"192.168.1.50"}, primary="not-an-ip")
        self.assertEqual(got, ipaddress.ip_network("192.168.1.0/24"))

    def test_primary_is_only_candidate(self):
        got = _subnet_for({"192.168.1.50"}, primary="192.168.1.50")
        self.assertEqual(got, ipaddress.ip_network("192.168.1.0/24"))

    def test_no_rfc1918_candidate_still_none_with_primary(self):
        got = _subnet_for({"127.0.0.1", "100.75.100.96"},
                          primary="100.75.100.96")
        self.assertIsNone(got)


class PrimaryIpv4ProbeTests(unittest.TestCase):
    def test_probe_failure_returns_none_not_raise(self):
        with mock.patch.object(capm.socket, "socket",
                               side_effect=OSError("no route")):
            self.assertIsNone(capm._primary_ipv4())

    def test_get_local_ips_uses_primary_probe(self):
        with mock.patch.object(capm, "_primary_ipv4",
                               return_value="192.168.1.50"):
            with mock.patch.object(capm.socket, "getaddrinfo",
                                   side_effect=OSError("no dns")):
                ips = capm.get_local_ips()
        self.assertIn("192.168.1.50", ips)
        self.assertIn("127.0.0.1", ips)


class SourceWiringTests(unittest.TestCase):
    def test_lan_subnet_consults_primary_probe(self):
        src = open(os.path.join(os.path.dirname(__file__), "..",
                                "netmon", "capture.py")).read()
        lan = src[src.index("def lan_subnet():"):src.index("class ScanTracker")]
        self.assertIn("_primary_ipv4()", lan)


if __name__ == "__main__":
    unittest.main()
