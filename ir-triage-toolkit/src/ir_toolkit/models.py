"""Shared data shapes. Every source is normalised into the same Event, so analysis is source-agnostic."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    source: str  # cloudtrail | okta | endpoint
    principal: str | None  # identity normalised across sources, e.g. "alex"
    actor: str | None  # identity as the source wrote it
    action: str
    target: str | None
    src_ip: str | None
    host: str | None
    country: str | None
    outcome: str  # success | failure | unknown
    raw: dict = field(compare=False, hash=False, repr=False)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "principal": self.principal,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "src_ip": self.src_ip,
            "host": self.host,
            "country": self.country,
            "outcome": self.outcome,
            "raw": self.raw,
        }


@dataclass(frozen=True)
class Finding:
    rule: str
    title: str
    severity: str
    technique_id: str
    principal: str | None
    src_ips: tuple[str, ...]
    event_ids: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    detail: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "technique_id": self.technique_id,
            "principal": self.principal,
            "src_ips": list(self.src_ips),
            "event_ids": list(self.event_ids),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "detail": self.detail,
        }


def make_event_id(source: str, raw: dict) -> str:
    """Stable id from the raw record, so the same log line always gets the same id."""
    digest = hashlib.sha256((source + json.dumps(raw, sort_keys=True)).encode()).hexdigest()
    return f"ev-{digest[:10]}"


def max_severity(severities: list[str]) -> str:
    return max(severities, key=SEVERITY_ORDER.__getitem__, default="low")
