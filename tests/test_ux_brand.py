"""Tests for the UX brand fix (2026-12-07): user-visible "netmon" -> "brutedash".

Staged by the 2026-12-06 weekly council review (UX H1) and the
2026-11-29 UX verdict (M1): the dashboard branded itself with the
internal module name "netmon" in the login page, the nav brand, every
page title, and the stale-data banner -- a name the home user never
chose and does not know. The product is brutedash (the loop-down banner
in the same file already said "Restart brutedash ...").

Fix pinned here (copy only -- no route, auth, session, or DB change):
- every served page title / brand / sign-in heading says "brutedash";
- the stale banner says "Check that brutedash is still running.";
- the status pill reads "Not updating" instead of the bare "STALE".
Internal strings (module paths, log prefixes, comments) are untouched.

Run: python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

try:
    from netmon import dashboard as dashm
except ImportError:  # Flask not installed: skip dashboard-only tests
    dashm = None

OLD_VISIBLE = ("netmon --", "netmon sign in", ">netmon<")


@unittest.skipIf(dashm is None, "Flask not installed")
class TestBrandStrings(unittest.TestCase):
    def test_templates_carry_brutedash_titles(self):
        self.assertIn("<title>brutedash -- sign in</title>", dashm.LOGIN_HTML)
        self.assertIn("<h1>brutedash sign in</h1>", dashm.LOGIN_HTML)
        self.assertIn("<title>brutedash -- owner only</title>",
                      dashm._OWNER_ONLY_HTML)
        self.assertIn("<title>brutedash -- your network, explained</title>",
                      dashm.INDEX_HTML)
        self.assertIn('<a class="brand" href="/">brutedash</a>',
                      dashm.INDEX_HTML)
        self.assertIn("<title>brutedash -- analyze pcap</title>",
                      dashm.PCAP_HTML)
        self.assertIn("<title>brutedash -- pcap results</title>",
                      dashm.PCAP_RESULT_HTML)
        self.assertIn("<title>brutedash -- slow down</title>",
                      dashm.PCAP_SLOWDOWN_HTML)
        self.assertIn("<title>brutedash -- ask your network</title>",
                      dashm.ASK_HTML)

    def test_no_old_visible_brand_in_templates(self):
        for tmpl in (dashm.LOGIN_HTML, dashm._OWNER_ONLY_HTML,
                     dashm.INDEX_HTML, dashm.PCAP_HTML,
                     dashm.PCAP_RESULT_HTML, dashm.PCAP_SLOWDOWN_HTML,
                     dashm.ASK_HTML):
            for old in OLD_VISIBLE:
                self.assertNotIn(old, tmpl)

    def test_stale_banner_and_pill_wording(self):
        self.assertIn("Check that brutedash is still running.",
                      dashm.INDEX_HTML)
        self.assertNotIn("Check that netmon is still running.",
                         dashm.INDEX_HTML)
        self.assertIn("&#9679; Not updating", dashm.INDEX_HTML)
        self.assertNotIn("&#9679; STALE", dashm.INDEX_HTML)

    def test_served_index_page_is_branded(self):
        dashm.app.config["TESTING"] = True
        client = dashm.app.test_client()
        r = client.get("/")
        body = r.get_data(as_text=True)
        # Signed-out visitors land on the sign-in page; both pages brand
        # as brutedash and neither leaks the old visible brand strings.
        self.assertIn("brutedash", body)
        for old in OLD_VISIBLE:
            self.assertNotIn(old, body)


if __name__ == "__main__":
    unittest.main()
