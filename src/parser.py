"""Log parser for JSONL and plain-text security events."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SecurityEvent:
    timestamp: str
    host: str
    source: str
    message: str
    event_id: int | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    bytes_out: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


def parse_events(path: Path) -> list[SecurityEvent]:
    """Parse JSONL or plain-text lines into normalized SecurityEvent records."""
    events: list[SecurityEvent] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text:
            continue
        if text.startswith("{"):
            data = json.loads(text)
            events.append(
                SecurityEvent(
                    timestamp=str(data.get("timestamp", "")),
                    host=str(data.get("host", "unknown")),
                    source=str(data.get("source", "generic")),
                    message=str(data.get("message", "")),
                    event_id=data.get("event_id"),
                    user=data.get("user"),
                    src_ip=data.get("src_ip"),
                    dst_ip=data.get("dst_ip"),
                    bytes_out=int(data.get("bytes_out") or 0),
                    raw=data,
                )
            )
        else:
            events.append(
                SecurityEvent(
                    timestamp="",
                    host="unknown",
                    source="plaintext",
                    message=text,
                    raw={"message": text},
                )
            )
    return events
