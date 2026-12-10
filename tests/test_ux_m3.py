"""Tests for the UX M3 fix (2026-12-10): unexplained codes explained.

Staged by the 2026-11-29 weekly UX verdict, item M3: the default
alert list rendered a raw MITRE badge (e.g. T1110) whose meaning
existed only in a hover tooltip, and printed "Follow-up ID:
<trace_id>" with no explanation of what to do with it.

Fix pinned here (rendering only -- DB, API JSON, and trace_id
minting in pipeline.py keep mitre_* / trace_id unchanged):
- the alert list (refreshInner, the default view) no longer renders
  the MITRE badge;
- the case timeline (toggleCase, the detail view) keeps the badge;
- both trace_id lines read "Reference number (quote this if you ask
  for help): ..." and "Follow-up ID" appears nowhere on the page.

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

REF_LABEL = "Reference number (quote this if you ask for help):"


def _slice(html, start_marker, end_marker):
    start = html.index(start_marker)
    end = html.index(end_marker, start)
    return html[start:end]


@unittest.skipIf(dashm is None, "Flask not installed")
class TestMitreBadgePlacement(unittest.TestCase):
    def test_alert_list_has_no_mitre_badge(self):
        alerts = _slice(dashm.INDEX_HTML,
                        "async function refreshInner()",
                        "async function refresh()")
        self.assertNotIn("badge mitre", alerts)
        self.assertNotIn("lead.mitre_id", alerts)

    def test_case_timeline_keeps_mitre_badge(self):
        case = _slice(dashm.INDEX_HTML,
                      "async function toggleCase(iid, btn)",
                      "async function closeCase(iid)")
        self.assertIn("badge mitre", case)
        self.assertIn("a.mitre_id", case)


@unittest.skipIf(dashm is None, "Flask not installed")
class TestReferenceNumberLabel(unittest.TestCase):
    def test_follow_up_id_gone_everywhere(self):
        self.assertNotIn("Follow-up ID", dashm.INDEX_HTML)

    def test_alert_list_uses_reference_label(self):
        alerts = _slice(dashm.INDEX_HTML,
                        "async function refreshInner()",
                        "async function refresh()")
        self.assertIn(REF_LABEL, alerts)
        self.assertIn("lead.trace_id", alerts)

    def test_case_timeline_uses_reference_label(self):
        case = _slice(dashm.INDEX_HTML,
                      "async function toggleCase(iid, btn)",
                      "async function closeCase(iid)")
        self.assertIn(REF_LABEL, case)
        self.assertIn("a.trace_id", case)


if __name__ == "__main__":
    unittest.main()
