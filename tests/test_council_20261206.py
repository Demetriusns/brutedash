"""Tests for the 2026-12-06 weekly council review: failures degrade
in plain language instead of leaking or crashing.

Quorum theme (2 of 3 reviewers, same failure class):
- UX H4: netmon/explainer.py's fallback returned the raw exception
  string ("The explainer hit an error: {e}.") straight into the
  dashboard Summary -- scary, unactionable, possibly a file path or
  API error. Now: the exception is logged server-side and the user
  gets a plain message with a next step.
- Robustness L8: netmon/selfcheck.py status_summary() called
  dbm.get_meta() unguarded (twice), so a corrupt/locked DB turned the
  dashboard status read into an exception exactly when the owner most
  needs that page. Now: meta reads degrade to None -> "never run".

Other reviewers' Highs (security H1/H2, robustness capture H1/H2,
UX H1 brand split) are single-reviewer this cycle and are staged as
next candidates in DEVLOG, not in this batch.

Run: python -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netmon import explainer as expm
from netmon import selfcheck as selfm


class TestExplainerPlainError(unittest.TestCase):
    def test_summary_failure_shows_plain_message_not_exception(self):
        secret_detail = "boom: /secret/path api_key=xyz"
        with mock.patch.object(expm, "build_evidence",
                               side_effect=RuntimeError(secret_detail)):
            summary, origin = expm.summarize(save=False)
        self.assertEqual(origin, "error")
        self.assertEqual(summary["headline"], "Summary unavailable")
        self.assertNotIn("boom", summary["whats_happening"])
        self.assertNotIn("/secret/path", summary["whats_happening"])
        self.assertNotIn("api_key", summary["whats_happening"])
        self.assertIn("alerts above are still up to date",
                      summary["whats_happening"])
        self.assertIn("Explain now", summary["whats_happening"])


class TestSelfcheckStatusDegrades(unittest.TestCase):
    def test_status_summary_survives_broken_db(self):
        with mock.patch.object(selfm.dbm, "get_meta",
                               side_effect=RuntimeError("db locked")):
            summary = selfm.status_summary()
        self.assertIsNone(summary["last_run_ts"])
        self.assertEqual(summary["status"], "never run")
        self.assertIn("platform", summary)
        self.assertIn("hostname", summary)

    def test_status_summary_normal_path_unchanged(self):
        values = {"selfcheck_last_ts": "1700000000",
                  "selfcheck_last_status": "ok"}
        with mock.patch.object(selfm.dbm, "get_meta",
                               side_effect=lambda k: values.get(k)):
            summary = selfm.status_summary()
        self.assertEqual(summary["last_run_ts"], 1700000000.0)
        self.assertEqual(summary["status"], "ok")


if __name__ == "__main__":
    unittest.main()
