"""CLI entry point for soc-alert-triage-agent."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from src.detector import detect_findings
from src.parser import parse_events
from src.triage import build_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOC L2 alert triage & MITRE ATT&CK agent.")
    parser.add_argument("--input", type=Path, required=True, help="Path to JSONL or log file.")
    parser.add_argument("--provider", default=None, help="offline | ollama | openai")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    args = parser.parse_args(argv)

    events = parse_events(args.input)
    findings = detect_findings(events)
    report = build_report(findings, provider=args.provider)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0

    print(f"SOC L2 Triage Report (provider={report.provider})")
    print(f"Findings: {report.total_findings} | Highest Severity: {report.highest_severity}")
    print(f"Summary: {report.executive_summary}\n")
    for item in report.findings:
        print(f"- [{item['severity']}] {item['mitre_id']} ({item['technique']}) on {item['host']}")
        print(f"  Detail: {item['summary']}")
        print(f"  Action: {item['recommended_action']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
