"""Tests for UX H1+H4 (2026-12-06): the cases "email for help" button
and the Forensic rewind explanation.

The 2026-11-29 UX verdict:
- H1: the cases list offered an "escalate to admin" button to a home
  user who has no admin and (with response.admin_email unset, the
  default) no way for the action to succeed. Fix pinned here:
  GET /api/incidents reports `helper_configured` (true only for a
  configured AND valid helper address); the served page offers
  "Email this case to someone who can help" only behind that flag,
  shows a plain note when no helper email is set up, and the
  escalated badge reads "waiting for help" -- the strings
  "escalate to admin" / "awaiting admin" are gone from dashboard.py.
- H4: the "Forensic rewind" heading had no explanation at all. The
  served page now carries one plain line under the heading.

The escalation backend is untouched: escalate.py, the state machine,
and /api/incidents/<id>/escalate keep their existing behaviour (their
own tests live in tests/test_response.py).

Run: python -m unittest discover -s tests -v
"""
import inspect
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import escalate as escm

try:
    from netmon import dashboard as dashm
except ImportError:  # Flask not installed: skip dashboard-only tests
    dashm = None

from helpers import fresh_db as _fresh_db, restore_db as _restore_db

NEW_BUTTON = "Email this case to someone who can help"
NO_HELPER_NOTE = "No helper email is set up yet"
REWIND_LINE = ("Rewind lets you look back at what your network was "
               "doing around a past alert, minute by minute.")


@unittest.skipIf(dashm is None, "Flask not installed")
class TestHelperConfiguredField(unittest.TestCase):
    def setUp(self):
        self._db = _fresh_db()
        self._old_admin_email = escm.admin_email
        dashm.app.config["TESTING"] = True
        self.client = dashm.app.test_client()

    def tearDown(self):
        escm.admin_email = self._old_admin_email
        _restore_db(*self._db)

    def _helper(self):
        r = self.client.get("/api/incidents?status=open")
        self.assertEqual(r.status_code, 200)
        return r.get_json()

    def test_unconfigured_reports_false(self):
        escm.admin_email = lambda: ""
        d = self._helper()
        self.assertIn("helper_configured", d)
        self.assertFalse(d["helper_configured"])
        self.assertIn("incidents", d)  # existing field unchanged

    def test_valid_address_reports_true(self):
        escm.admin_email = lambda: "helper@example.com"
        self.assertTrue(self._helper()["helper_configured"])

    def test_invalid_address_reports_false(self):
        escm.admin_email = lambda: "not-an-email"
        self.assertFalse(self._helper()["helper_configured"])

    def test_whitespace_address_reports_false(self):
        escm.admin_email = lambda: "   "
        self.assertFalse(self._helper()["helper_configured"])


@unittest.skipIf(dashm is None, "Flask not installed")
class TestServedPageCopy(unittest.TestCase):
    def setUp(self):
        dashm.app.config["TESTING"] = True
        self.client = dashm.app.test_client()

    def test_page_carries_new_copy(self):
        body = self.client.get("/").get_data(as_text=True)
        self.assertIn(NEW_BUTTON, body)
        self.assertIn(NO_HELPER_NOTE, body)
        self.assertIn("waiting for help", body)
        self.assertIn(REWIND_LINE, body)

    def test_old_admin_strings_gone_from_dashboard_source(self):
        src = inspect.getsource(dashm)
        self.assertNotIn("escalate to admin", src)
        self.assertNotIn("awaiting admin", src)
        self.assertNotIn("your administrator", src)

    def test_button_is_gated_on_helper_flag_in_source(self):
        # The button may only render behind the helperOk branch; the
        # unconfigured branch renders the explanatory note instead.
        src = inspect.getsource(dashm)
        self.assertIn("d.helper_configured", src)
        self.assertIn("helperOk", src)


if __name__ == "__main__":
    unittest.main()
