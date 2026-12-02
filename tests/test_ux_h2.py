"""Tests for UX H2 (2026-12-02): the owner-only page's button label.

The 2026-11-29 UX verdict (H2): the "Owner sign-in required" page had
a button labelled "Sign in as owner" whose form POSTs to /logout --
clicking it signs the viewer OUT. The action is correct and necessary
(a viewer must sign out before the owner can sign in: /logout clears
the session and redirects to /login), but the label hid the sign-out.

Fix pinned here: the label now reads "Sign out and sign in as owner".
Nothing else changes -- the form still POSTs to /logout, and following
it still clears the session and lands on /login.

Auth is faked by patching dashboard._auth (the single resolver every
auth check goes through) and planting the role in the signed session,
the same end state a real viewer sign-in produces.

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

NEW_LABEL = "Sign out and sign in as owner"
OLD_BUTTON = ">Sign in as owner<"


@unittest.skipIf(dashm is None, "Flask not installed")
class TestOwnerOnlyLabel(unittest.TestCase):
    def setUp(self):
        self._old_auth = dashm._auth
        dashm._auth = lambda: ("owner-x", "viewer-x")
        dashm.app.config["TESTING"] = True
        self.client = dashm.app.test_client()
        with self.client.session_transaction() as sess:
            sess["role"] = "viewer"

    def tearDown(self):
        dashm._auth = self._old_auth

    def _role(self):
        with self.client.session_transaction() as sess:
            return sess.get("role")

    def test_source_template_label_is_honest(self):
        self.assertIn(NEW_LABEL, dashm._OWNER_ONLY_HTML)
        self.assertNotIn(OLD_BUTTON, dashm._OWNER_ONLY_HTML)
        # The form itself is unchanged: it still POSTs to /logout.
        self.assertIn('<form action="/logout" method="post"',
                      dashm._OWNER_ONLY_HTML)

    def test_ask_page_for_viewer_shows_honest_label(self):
        r = self.client.get("/ask")
        self.assertEqual(r.status_code, 403)
        body = r.get_data(as_text=True)
        self.assertIn(NEW_LABEL, body)
        self.assertNotIn(OLD_BUTTON, body)
        self.assertIn('<form action="/logout" method="post"', body)

    def test_owner_required_get_for_viewer_shows_honest_label(self):
        r = self.client.get("/reports/compliance.html")
        self.assertEqual(r.status_code, 403)
        body = r.get_data(as_text=True)
        self.assertIn("Owner sign-in required", body)
        self.assertIn(NEW_LABEL, body)
        self.assertNotIn(OLD_BUTTON, body)

    def test_button_flow_signs_out_to_login(self):
        # What the label now promises: POST /logout clears the viewer
        # session and lands on the sign-in page.
        r = self.client.post("/logout")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers.get("Location", ""))
        self.assertIsNone(self._role())


if __name__ == "__main__":
    unittest.main()
