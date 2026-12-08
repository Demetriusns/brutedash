"""Tests for the UX M2 fix (2026-12-08): summary origin in plain English.

Staged by the 2026-11-29 weekly UX verdict, item M2: the summary's
origin is internal vocabulary -- "llm" / "rule-based" -- and the
dashboard printed it raw in three places (the summary line, the
"Summary updated" note, and the pcap results page), where it means
nothing to the home user.

Fix pinned here (rendering only -- explainer, DB, and API JSON keep
origin as "llm"/"rule-based"):
- user-visible renders map llm -> "written with AI help" and
  rule-based -> "written by the built-in rules" (ORIGIN_WORDS in
  Python, ORIGIN_WORDS/originWords in the dashboard JS);
- an unknown or absent origin renders no phrase at all, never raw.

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
class TestOriginWordsMap(unittest.TestCase):
    def test_python_map(self):
        self.assertEqual(dashm.ORIGIN_WORDS["llm"], "written with AI help")
        self.assertEqual(dashm.ORIGIN_WORDS["rule-based"],
                         "written by the built-in rules")

    def test_js_helper_in_dashboard_page(self):
        self.assertIn('llm:"written with AI help"', dashm.INDEX_HTML)
        self.assertIn('"rule-based":"written by the built-in rules"',
                      dashm.INDEX_HTML)
        self.assertIn("function originWords(origin)", dashm.INDEX_HTML)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestRawOriginGoneFromRenders(unittest.TestCase):
    def test_dashboard_js_sites(self):
        # Summary line and the "Summary updated" note both go through
        # originWords(); neither prints the raw origin any more.
        self.assertNotIn("(${esc(s.origin)},", dashm.INDEX_HTML)
        self.assertNotIn("esc(d.origin)", dashm.INDEX_HTML)
        self.assertIn("originWords(s.origin)", dashm.INDEX_HTML)
        self.assertIn("originWords(d.origin)", dashm.INDEX_HTML)

    def test_pcap_template_site(self):
        self.assertNotIn("({{ summary.origin }})", dashm.PCAP_RESULT_HTML)
        self.assertIn("origin_words", dashm.PCAP_RESULT_HTML)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestPcapRender(unittest.TestCase):
    def _render(self, origin, with_map=True):
        from flask import render_template_string
        summary = {"headline": "Nothing serious", "origin": origin,
                   "whats_happening": "Quiet.",
                   "stands_out": [], "suggested_actions": []}
        kwargs = dict(filename="x.pcap", packets=1, summary=summary,
                      alerts=[], sev_words=dashm.SEV_WORDS)
        if with_map:
            kwargs["origin_words"] = dashm.ORIGIN_WORDS
        with dashm.app.app_context():
            return render_template_string(dashm.PCAP_RESULT_HTML, **kwargs)

    def test_llm_origin_plain(self):
        html = self._render("llm")
        self.assertIn("(written with AI help)", html)
        self.assertNotIn("(llm)", html)

    def test_rule_based_origin_plain(self):
        html = self._render("rule-based")
        self.assertIn("(written by the built-in rules)", html)
        self.assertNotIn("(rule-based)", html)

    def test_unknown_origin_renders_no_phrase(self):
        html = self._render("something-new")
        self.assertNotIn("something-new", html)

    def test_missing_map_still_renders(self):
        # Callers that predate the map (e.g. the C1 test) must not break.
        html = self._render("llm", with_map=False)
        self.assertIn("Nothing serious", html)
        self.assertNotIn("(llm)", html)


if __name__ == "__main__":
    unittest.main()
