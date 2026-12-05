import json
import unittest
from winlin_audit.diff import compare_reports
from winlin_audit.models import AuditReport, Finding, Severity, Status
from winlin_audit.report import render_html, render_json, render_markdown, render_table


class ReportAndDiffTest(unittest.TestCase):
    def _sample(self) -> AuditReport:
        return AuditReport(
            hostname="srv-01",
            platform="linux",
            timestamp_utc="2026-11-18T12:00:00Z",
            findings=[
                Finding("LIN-SSH-001", "SSH Root", "linux", Severity.HIGH, Status.PASS, "no", "ok"),
                Finding("LIN-SYS-002", "SYN Cookies", "linux", Severity.MEDIUM, Status.FAIL, "0", "set 1"),
            ],
        )

    def test_score_and_renderers(self):
        r = self._sample()
        self.assertEqual(r.score, 92)
        self.assertIn("srv-01", render_table(r))
        parsed = json.loads(render_json(r))
        self.assertEqual(parsed["score"], 92)
        self.assertIn("| `LIN-SSH-001` |", render_markdown(r))
        self.assertIn("<table>", render_html(r))

    def test_baseline_drift(self):
        old = {"findings": [{"check_id": "LIN-SSH-001", "status": "PASS"}]}
        new = {"findings": [{"check_id": "LIN-SSH-001", "status": "FAIL"}]}
        drifts = compare_reports(old, new)
        self.assertEqual(len(drifts), 1)
        self.assertEqual(drifts[0].previous, "PASS")
        self.assertEqual(drifts[0].current, "FAIL")


if __name__ == "__main__":
    unittest.main()
