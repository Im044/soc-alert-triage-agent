"""MITRE ATT&CK rule engine for SOC L2 alert enrichment."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.parser import SecurityEvent


@dataclass(frozen=True)
class Finding:
    severity: str
    mitre_id: str
    technique: str
    host: str
    summary: str
    recommended_action: str
    event: SecurityEvent


def detect_findings(events: list[SecurityEvent]) -> list[Finding]:
    """Apply deterministic MITRE ATT&CK detection rules to normalized events."""
    findings: list[Finding] = []
    for ev in events:
        msg = ev.message.lower()

        if ev.event_id == 4625 or "failed password" in msg or "failed logon" in msg:
            findings.append(
                Finding(
                    severity="HIGH",
                    mitre_id="T1110",
                    technique="Brute Force",
                    host=ev.host,
                    summary=f"Authentication failure on {ev.host} for user '{ev.user or 'unknown'}' from {ev.src_ip or 'unknown'}.",
                    recommended_action="Block/rate-limit source IP at perimeter firewall and verify account lockout status.",
                    event=ev,
                )
            )

        if re.search(r"powershell.*(-enc|-encodedcommand)", msg):
            findings.append(
                Finding(
                    severity="CRITICAL",
                    mitre_id="T1059.001",
                    technique="PowerShell Encoded Execution",
                    host=ev.host,
                    summary=f"Encoded PowerShell execution observed on {ev.host} by '{ev.user or 'unknown'}'.",
                    recommended_action="Isolate host in EDR, decode Base64 payload, and inspect parent process tree.",
                    event=ev,
                )
            )

        if "sudo" in msg and ("/bin/bash" in msg or "/bin/sh" in msg):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    mitre_id="T1548.003",
                    technique="Sudo and Sudo Caching",
                    host=ev.host,
                    summary=f"Interactive root shell spawned via sudo on {ev.host} by '{ev.user or 'unknown'}'.",
                    recommended_action="Confirm change ticket with operator and review commands in auditd/bash history.",
                    event=ev,
                )
            )

        if ev.bytes_out >= 50_000_000 or "large outbound" in msg:
            findings.append(
                Finding(
                    severity="HIGH",
                    mitre_id="T1041",
                    technique="Exfiltration Over C2 Channel",
                    host=ev.host,
                    summary=f"High-volume outbound transfer ({ev.bytes_out:,} bytes) from {ev.host} to {ev.dst_ip or 'external'}.",
                    recommended_action="Inspect NetFlow/PCAP for destination IP reputation and quarantine host if unauthorized.",
                    event=ev,
                )
            )

    return findings
