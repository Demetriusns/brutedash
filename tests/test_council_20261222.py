"""Council review 2026-12-22 -- lan_subnet VPN/CGNAT pick.

Robustness backlog item ("lan_subnet VPN pick", named in the
2026-12-21 DEVLOG next-candidates): capture.lan_subnet() iterated
get_local_ips() -- a set -- and returned the /24 of the first
non-loopback IPv4 it met. Reproduced by the head at HEAD 4aaec4a:
with {127.0.0.1, 192.168.1.50, 100.75.100.96} the function returned
the Tailscale CGNAT network 100.75.100.0/24 in 5 of 8 PYTHONHASHSEED
processes and the real LAN in 3; with only CGNAT + link-local
addresses present it returned the link-local /24. In whole-network
mode that network decides which devices count as LAN devices, so
the misclassification flipped per process start.

Fix: only RFC1918 addresses (10/8, 172.16/12, 192.168/16) qualify,
the numerically lowest wins (deterministic), and with no qualifying
address the function returns None -- the Aggregator already guards
`self.lan is not None`. The NETMON_LAN_SUBNET override is unchanged.

Run: python -m unittest discover -s tests -v
"""
import ipaddress
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import capture as capm


def _subnet_for(ips, env=None):
    with mock.patch.object(capm, "get_local_ips", return_value=set(ips)):
        with mock.patch.dict(os.environ, env or {}, clear=False):
            if not env or "NETMON_LAN_SUBNET" not in env:
                os.environ.pop("NETMON_LAN_SUBNET", None)
            return capm.lan_subnet()


class LanSubnetPickTests(unittest.TestCase):
    def test_rfc1918_wins_over_cgnat(self):
        got = _subnet_for({"127.0.0.1", "192.168.1.50", "100.75.100.96"})
        self.assertEqual(got, ipaddress.ip_network("192.168.1.0/24"))

    def test_rfc1918_wins_over_link_local_and_public(self):
        got = _subnet_for({"169.254.9.9", "8.8.8.8", "10.0.0.7"})
        self.assertEqual(got, ipaddress.ip_network("10.0.0.0/24"))

    def test_deterministic_lowest_rfc1918_wins(self):
        ips = {"192.168.1.50", "10.0.0.7", "172.16.3.4"}
        expected = ipaddress.ip_network("10.0.0.0/24")
        # Set order is the input; the result must not depend on it.
        for _ in range(5):
            self.assertEqual(_subnet_for(ips), expected)

    def test_no_rfc1918_returns_none(self):
        for ips in ({"127.0.0.1", "100.75.100.96"},
                    {"127.0.0.1", "169.254.9.9"},
                    {"127.0.0.1", "8.8.8.8"},
                    {"127.0.0.1"},
                    set()):
            self.assertIsNone(_subnet_for(ips), ips)

    def test_172_range_boundaries(self):
        # 172.16.0.0/12 is RFC1918; 172.32.0.0 is public space.
        self.assertEqual(_subnet_for({"172.31.255.9"}),
                         ipaddress.ip_network("172.31.255.0/24"))
        self.assertIsNone(_subnet_for({"172.32.0.9"}))

    def test_env_override_still_wins(self):
        got = _subnet_for({"192.168.1.50"},
                          env={"NETMON_LAN_SUBNET": "10.9.0.0/16"})
        self.assertEqual(got, ipaddress.ip_network("10.9.0.0/16"))

    def test_invalid_env_override_falls_through_to_pick(self):
        got = _subnet_for({"192.168.1.50"},
                          env={"NETMON_LAN_SUBNET": "not-a-net"})
        self.assertEqual(got, ipaddress.ip_network("192.168.1.0/24"))

    def test_unparseable_candidate_skipped(self):
        got = _subnet_for({"not-an-ip", "192.168.0.20"})
        self.assertEqual(got, ipaddress.ip_network("192.168.0.0/24"))


if __name__ == "__main__":
    unittest.main()
