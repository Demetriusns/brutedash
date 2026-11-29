"""Tests for the 2026-11-29 weekly council review: UX C1 severity words.

C1 (Critical, UX reviewer, head-agreed): the words a user reads never
matched the words they filter by. Alert badges on the triage queue spoke
plain English ("Act now / Needs attention / Worth a look / Heads up",
SEV_WORDS), but the Urgency filter offered raw "Critical/High/Medium/Low",
the pcap results page showed "[Critical]", and the device history, IP
intel, case-incident and attack-surface views all printed the raw severity
word too. One vocabulary everywhere now: every user-facing severity
display goes through the SEV_WORDS map. Filter values stay the raw
severity strings -- the client-side filter compares against a.severity --
only the visible labels change.

Quorum: C1 is the week's only Critical; the head verified it in source
(dashboard.py:707-711 filter, :934 SEV_WORDS, :1066 badges, :1291/:1401/
:1683 raw "[severity]" lists, :1865 sevBadge, :2402 pcap template).
Other reviewers' Highs (security H1/H2/H3, robustness H1/H2, UX H1/H2)
are staged as next candidates in DEVLOG, not in this batch.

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

try:
    import app as appm
except ImportError:
    appm = None


@unittest.skipIf(dashm is None, "Flask not installed")
class TestC1SeverityWords(unittest.TestCase):
    def test_filter_options_show_plain_words(self):
        # Values stay raw (the JS filter compares a.severity to the
        # value); only the labels the user reads change.
        for raw, words in (("Critical", "Act now"),
                           ("High", "Needs attention"),
                           ("Medium", "Worth a look"),
                           ("Low", "Heads up")):
            self.assertIn(
                '<option value="%s">%s</option>' % (raw, words),
                dashm.INDEX_HTML)
            self.assertNotIn(
                '<option value="%s">%s</option>' % (raw, raw),
                dashm.INDEX_HTML)

    def test_no_raw_severity_brackets_left_in_dashboard_js(self):
        # Device history, IP intel and case-incident lists all printed
        # "[Critical]"-style badges; they now go through sevWords().
        self.assertIn("function sevWords", dashm.INDEX_HTML)
        self.assertNotIn("[${esc(a.severity)}]", dashm.INDEX_HTML)
        self.assertNotIn("[${esc(c.severity)}]", dashm.INDEX_HTML)
        self.assertGreaterEqual(
            dashm.INDEX_HTML.count("sevWords(a.severity)"), 3)
        # The deeper-scan (Nuclei) findings table labels its column
        # "Urgency" but printed the raw word in the badge; same fix.
        self.assertIn("sevWords(f.severity)", dashm.INDEX_HTML)

    def test_sev_badge_uses_plain_words(self):
        self.assertIn("sevWords(sev)", dashm.INDEX_HTML)
        # The badge helper must not print the raw word any more.
        badge = dashm.INDEX_HTML.split(
            "function sevBadge(sev){", 1)[1].split("}", 1)[0]
        self.assertNotIn("esc(sev)", badge)

    def test_triage_badges_still_plain(self):
        # Guard: the one place that already spoke plain English keeps
        # doing so.
        self.assertIn("SEV_WORDS[g.sev]", dashm.INDEX_HTML)

    @unittest.skipIf(appm is None, "demo app not importable")
    def test_python_sev_words_matches_demo_app(self):
        self.assertEqual(dashm.SEV_WORDS, appm.SEV_WORDS)

    def test_pcap_results_use_plain_words(self):
        from flask import render_template_string
        summary = {"headline": "Nothing serious",
                   "origin": "rule-based",
                   "whats_happening": "Quiet.",
                   "stands_out": [], "suggested_actions": []}
        alerts = [{"severity": "Critical", "title": "Knocking",
                   "detail": "d", "meaning": "m",
                   "is_normal": "n", "what_to_do": "w"}]
        with dashm.app.app_context():
            html = render_template_string(
                dashm.PCAP_RESULT_HTML, filename="x.pcap", packets=1,
                summary=summary, alerts=alerts,
                sev_words=dashm.SEV_WORDS)
        self.assertIn("[Act now]", html)
        self.assertNotIn("[Critical]", html)


if __name__ == "__main__":
    unittest.main()
