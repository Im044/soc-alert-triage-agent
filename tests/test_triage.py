"""Unit and integration tests for soc-alert-triage-agent."""

from __future__ import annotations

import unittest
from pathlib import Path

from src.detector import detect_findings
from src.parser import parse_events
from src.triage import build_report

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample_alerts.jsonl"


class TestSocAlertTriage(unittest.TestCase):
    def test_parses_and_detects_mitre_techniques(self) -> None:
        events = parse_events(SAMPLE)
        self.assertEqual(len(events), 4)

        findings = detect_findings(events)
        mitre_ids = {f.mitre_id for f in findings}
        self.assertEqual(mitre_ids, {"T1110", "T1059.001", "T1548.003", "T1041"})

    def test_builds_sorted_offline_report(self) -> None:
        findings = detect_findings(parse_events(SAMPLE))
        report = build_report(findings, provider="offline")
        self.assertEqual(report.total_findings, 4)
        self.assertEqual(report.highest_severity, "CRITICAL")
        self.assertEqual(report.findings[0]["mitre_id"], "T1059.001")

    def test_rejects_unknown_provider(self) -> None:
        with self.assertRaises(ValueError):
            build_report([], provider="invalid")


if __name__ == "__main__":
    unittest.main()
