"""Tests for the UX M4–M8 fixes (2026-12-13): one word for "seen",
an explained AI verdict button, no config.yaml homework on the
sign-in page, an honest delete button, and a plain allowlist note.

Staged by the 2026-11-29 weekly UX verdict, items M4–M8. All fixes
are display copy only — status values, API payloads, and behaviour
are unchanged, and the tests pin that too (the status filter keeps
value="acknowledged" while its label becomes "Seen").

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


@unittest.skipIf(dashm is None, "Flask not installed")
class TestM4OneWordForSeen(unittest.TestCase):
    def test_filter_label_is_seen_value_unchanged(self):
        self.assertIn('<option value="acknowledged">Seen</option>',
                      dashm.INDEX_HTML)
        self.assertNotIn('<option value="acknowledged">Acknowledged</option>',
                         dashm.INDEX_HTML)

    def test_button_and_filter_agree(self):
        self.assertIn("Mark seen", dashm.INDEX_HTML)

    def test_rule_health_header_is_seen(self):
        self.assertIn("<th>Seen</th>", dashm.INDEX_HTML)
        self.assertNotIn("<th>Acknowledged</th>", dashm.INDEX_HTML)

    def test_rule_health_copy_uses_seen(self):
        self.assertIn("what you've marked seen or dismissed",
                      dashm.INDEX_HTML)
        self.assertNotIn("what you've acknowledged or dismissed",
                         dashm.INDEX_HTML)
        self.assertIn("once alerts have been marked seen or dismissed",
                      dashm.INDEX_HTML)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestM5AiVerdictExplained(unittest.TestCase):
    def test_button_has_plain_tooltip(self):
        self.assertIn(
            'title="Ask the AI for a second opinion on this alert, '
            'in plain English"', dashm.INDEX_HTML)

    def test_verdict_is_labelled_second_opinion(self):
        self.assertIn('"AI second opinion: " + d.verdict',
                      dashm.INDEX_HTML)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestM6LoginViewerNote(unittest.TestCase):
    def _render_login(self):
        from flask import render_template_string
        with dashm.app.app_context():
            return render_template_string(
                dashm.LOGIN_HTML, viewer_note=True, error=None,
                cleartext_warning=False)

    def test_no_config_yaml_homework(self):
        html = self._render_login()
        self.assertNotIn("config.yaml", html)
        self.assertNotIn("auth.viewer_password", html)

    def test_note_still_says_use_owner_password(self):
        html = self._render_login()
        self.assertIn("Viewer sign-in isn't set up on this box", html)
        self.assertIn("use the owner password", html)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestM7DeleteOldData(unittest.TestCase):
    def test_button_says_what_it_does(self):
        self.assertIn('onclick="pruneNow()">Delete old data now</button>',
                      dashm.INDEX_HTML)
        self.assertNotIn('onclick="pruneNow()">Prune now</button>',
                         dashm.INDEX_HTML)

    def test_section_explains_deletion(self):
        self.assertIn("Old records are deleted automatically after the "
                      "windows below. This button deletes them now.",
                      dashm.INDEX_HTML)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestM8AllowlistNotePlain(unittest.TestCase):
    def test_note_is_plain(self):
        self.assertIn("If what you type appears anywhere in an alert "
                      "-- an address, a device, a website name -- that "
                      "alert is silenced.", dashm.INDEX_HTML)

    def test_old_jargon_gone(self):
        self.assertNotIn("A pattern matches when it appears anywhere "
                         "in the alert's identifying text",
                         dashm.INDEX_HTML)
        self.assertNotIn("an IP:port, a domain", dashm.INDEX_HTML)


if __name__ == "__main__":
    unittest.main()
