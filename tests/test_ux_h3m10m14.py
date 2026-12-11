"""Tests for UX H3+M10+M14 (2026-12-11): demo pages in plain words.

Staged by the 2026-11-29 weekly UX verdict, items H3, M10 and M14 —
all three live on the public demo pages in app.py:

- H3: the front door led with "Paste a sign-in log from a computer
  below...", asking a home user for a log they don't have. It now
  leads with the sample: "The sample log is already filled in — just
  hit Analyze to see it work. (Got your own sign-in log? Paste it
  over the sample.)"
- M14: the results page's red "seen before" tag had no definition.
  It now reads "seen before — this address showed up in an earlier
  scan".
- M10: the brief page heading showed a bare IP and the label
  "Observed pattern:". The heading now glosses the address —
  "What happened: {{ ip }} (an internet address)" — and the label
  reads "What happened:".

Copy only: routes, analysis logic and the brief.observed_pattern
data field are unchanged.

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
class TestFrontDoorH3(unittest.TestCase):
    def test_sample_first_wording(self):
        self.assertIn("The sample log is already filled in", appm.INDEX_HTML)
        self.assertIn("just hit <b>Analyze</b> to", appm.INDEX_HTML)
        self.assertIn("(Got your own sign-in log? Paste it over the sample.)",
                      appm.INDEX_HTML)

    def test_paste_first_lead_gone(self):
        self.assertNotIn("Paste a sign-in log from a computer below",
                         appm.INDEX_HTML)


@unittest.skipIf(appm is None, "Flask not installed")
class TestSeenBeforeM14(unittest.TestCase):
    def test_tag_explains_itself(self):
        self.assertIn("seen before &mdash; this address showed up in an "
                      "earlier scan", appm.RESULTS_HTML)

    def test_bare_tag_gone(self):
        self.assertNotIn('<span class="tag">seen before</span>',
                         appm.RESULTS_HTML)


@unittest.skipIf(appm is None, "Flask not installed")
class TestBriefM10(unittest.TestCase):
    def test_heading_glosses_address(self):
        self.assertIn("What happened: {{ ip }} (an internet address)",
                      appm.BRIEF_HTML)

    def test_label_is_plain(self):
        self.assertIn("What happened: {{ brief.observed_pattern }}",
                      appm.BRIEF_HTML)
        self.assertNotIn("Observed pattern", appm.BRIEF_HTML)


if __name__ == "__main__":
    unittest.main()
