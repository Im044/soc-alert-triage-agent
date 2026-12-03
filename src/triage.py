"""AI triage summarizer supporting offline rules, local Ollama, and OpenAI-compatible APIs."""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import asdict, dataclass

from src.detector import Finding

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass(frozen=True)
class TriageReport:
    provider: str
    total_findings: int
    highest_severity: str
    findings: list[dict]
    executive_summary: str


def _offline_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No suspicious MITRE ATT&CK indicators matched in the supplied logs."
    hosts = sorted({f.host for f in findings})
    techniques = ", ".join(sorted({f"{f.mitre_id} ({f.technique})" for f in findings}))
    return (
        f"Detected {len(findings)} alert(s) across host(s) {', '.join(hosts)} "
        f"matching {techniques}. Prioritize CRITICAL/HIGH hosts for immediate EDR containment."
    )


def _llm_summary(findings: list[Finding], provider: str) -> str:
    if not findings:
        return _offline_summary(findings)

    bullet_lines = "\n".join(
        f"- [{f.severity}] {f.mitre_id} {f.technique} on {f.host}: {f.summary}"
        for f in findings
    )
    prompt = (
        "You are a Tier-2 SOC Analyst. Summarize these findings in 3 concise sentences "
        "with immediate containment priorities:\n" + bullet_lines
    )

    if provider == "ollama":
        base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        model = os.environ.get("OLLAMA_MODEL", "qwen3.5:2b")
        body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8")
        req = urllib.request.Request(
            f"{base_url}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8")).get("response", "").strip()

    api_key = os.environ.get("LLM_API_KEY", "").strip()
    if not api_key or api_key == "your-api-key-here":
        raise ValueError("LLM_API_KEY must be set when TRIAGE_PROVIDER=openai.")
    base_url = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("LLM_MODEL", "gpt-4o-mini")
    body = json.dumps(
        {
            "model": model,
            "temperature": 0.1,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"].strip()


def build_report(findings: list[Finding], provider: str | None = None) -> TriageReport:
    active_provider = (provider or os.environ.get("TRIAGE_PROVIDER", "offline")).strip().lower()
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    highest = ordered[0].severity if ordered else "NONE"

    if active_provider in {"ollama", "openai"}:
        summary = _llm_summary(ordered, active_provider)
    elif active_provider == "offline":
        summary = _offline_summary(ordered)
    else:
        raise ValueError(f"Unsupported TRIAGE_PROVIDER '{active_provider}'.")

    serialized = [
        {
            "severity": f.severity,
            "mitre_id": f.mitre_id,
            "technique": f.technique,
            "host": f.host,
            "summary": f.summary,
            "recommended_action": f.recommended_action,
            "event": asdict(f.event),
        }
        for f in ordered
    ]

    return TriageReport(
        provider=active_provider,
        total_findings=len(ordered),
        highest_severity=highest,
        findings=serialized,
        executive_summary=summary,
    )
