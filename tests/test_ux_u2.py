"""Tests for the 2026-11-29 daily build: UX U2 plain-language batch
(council review 2026-11-22, staged for the daily-build queue).

U2: the app.py demo front door was technician-only end to end --
"mini SOC analyst", "Paste an SSH auth log", raw severity words,
"Generate brief", "Technical brief" with an "origin:" line, and a
rule-based fallback ordering the reader to use fail2ban and rotate
credentials. The front door now speaks the dashboard's plain words:
the SEV_WORDS map (Critical "Act now", High "Needs attention",
Medium "Worth a look", Low "Heads up") mirrors dashboard.py:934.

The shipped U12 decision stands and is not re-litigated here: the
results count column stays "Count" with per-kind plain labels.

Run: python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

try:
    import app as appm
except ImportError:  # Flask not installed: skip app-only tests
    appm = None


@unittest.skipIf(appm is None, "Flask not installed")
class TestU2FrontDoorCopy(unittest.TestCase):
    def test_index_heading_and_intro_plain(self):
        self.assertIn("who tried to break in, in plain English",
                      appm.INDEX_HTML)
        self.assertIn("The sample log is already filled in",
                      appm.INDEX_HTML)
        self.assertNotIn("mini SOC analyst", appm.INDEX_HTML)
        self.assertNotIn("Paste an SSH auth log", appm.INDEX_HTML)

    def test_results_headers_and_button_plain(self):
        self.assertIn("<th>Address</th>", appm.RESULTS_HTML)
        self.assertIn("<th>How serious</th>", appm.RESULTS_HTML)
        self.assertIn("Explain this one", appm.RESULTS_HTML)
        self.assertIn("No sign-in attacks found in this log.",
                      appm.RESULTS_HTML)
        self.assertNotIn("<th>IP</th>", appm.RESULTS_HTML)
        self.assertNotIn("<th>Severity</th>", appm.RESULTS_HTML)
        self.assertNotIn("Generate brief", appm.RESULTS_HTML)
        self.assertNotIn("repeat attacker", appm.RESULTS_HTML)
        self.assertNotIn("No brute-force activity detected.",
                         appm.RESULTS_HTML)
        # U12 stands: "Count" header and per-kind labels untouched.
        self.assertIn("<th>Count</th>", appm.RESULTS_HTML)

    def test_history_headers_plain(self):
        self.assertIn("<th>How serious</th>", appm.HISTORY_HTML)
        self.assertNotIn("<th>Severity</th>", appm.HISTORY_HTML)

    def test_brief_heading_and_no_origin(self):
        self.assertIn("What happened:", appm.BRIEF_HTML)
        self.assertNotIn("Technical brief:", appm.BRIEF_HTML)
        self.assertNotIn("origin:", appm.BRIEF_HTML)

    def test_sev_words_mirror_dashboard(self):
        self.assertEqual(appm.SEV_WORDS, {
            "Critical": "Act now", "High": "Needs attention",
            "Medium": "Worth a look", "Low": "Heads up"})
        path = os.path.join(os.path.dirname(__file__), "..",
                            "netmon", "dashboard.py")
        with open(path) as f:
            src = f.read()
        for sev, words in appm.SEV_WORDS.items():
            self.assertIn(f'{sev}:"{words}"', src)

    def test_results_render_uses_plain_severity(self):
        with appm.app.test_request_context():
            from flask import render_template_string
            html = render_template_string(
                appm.RESULTS_HTML, scanned_at="now", coverage=[],
                sev_words=appm.SEV_WORDS,
                findings=[{"ip": "203.0.113.7", "count": 25,
                           "severity": "High", "kind": "brute_force",
                           "count_label": "failed logins",
                           "detail": "", "repeat": True}])
        self.assertIn("Needs attention", html)
        self.assertIn("seen before", html)
        self.assertIn("Explain this one", html)
        self.assertNotIn(">High<", html)

    def test_history_render_uses_plain_severity(self):
        with appm.app.test_request_context():
            from flask import render_template_string
            html = render_template_string(
                appm.HISTORY_HTML, sev_words=appm.SEV_WORDS,
                rows=[("203.0.113.7", 25, "Medium", "2026-11-29")])
        self.assertIn("Worth a look", html)
        self.assertNotIn(">Medium<", html)

    def test_brief_render_uses_plain_severity_no_origin(self):
        with appm.app.test_request_context():
            from flask import render_template_string
            html = render_template_string(
                appm.BRIEF_HTML, ip="203.0.113.7",
                sev_words=appm.SEV_WORDS,
                brief={"severity": "Critical",
                       "observed_pattern": "x",
                       "recommended_actions": ["y"]})
        self.assertIn("What happened: 203.0.113.7", html)
        self.assertIn("Act now", html)
        self.assertNotIn("origin:", html)


@unittest.skipIf(appm is None, "Flask not installed")
class TestU2FallbackBrief(unittest.TestCase):
    def test_rule_based_brief_plain_words(self):
        brief = appm.rule_based_brief("203.0.113.7", 25, "High")
        self.assertIn("tried to sign in and failed 25 times",
                      brief["observed_pattern"])
        self.assertIn("looks like someone trying to break in",
                      brief["observed_pattern"])
        self.assertEqual(brief["recommended_actions"], [
            "Block this address in your router or firewall settings.",
            "Check whether any sign-in from this address ever succeeded.",
            "Change the passwords on the accounts it tried.",
        ])
        for banned in ("fail2ban", "rotate credentials",
                       "brute-force attack", "firewall (or fail2ban)"):
            self.assertNotIn(banned, brief["observed_pattern"])
            for action in brief["recommended_actions"]:
                self.assertNotIn(banned, action)


@unittest.skipIf(appm is None, "Flask not installed")
class TestU2ReadmePitch(unittest.TestCase):
    def test_readme_glosses_soc(self):
        path = os.path.join(os.path.dirname(__file__), "..", "README.md")
        with open(path) as f:
            text = f.read()
        self.assertIn("security-operations (SOC) analyst", text)
        self.assertNotIn("A mini SOC analyst for a home network", text)


if __name__ == "__main__":
    unittest.main()
