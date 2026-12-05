"""Parsers for cloud (AWS CloudTrail), identity (Okta System Log) and endpoint (EDR-style) logs.

Each turns a source-specific record into the common Event shape, including one normalised
`principal`, so the same person can be followed across cloud, identity and endpoint data.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from ir_toolkit.models import Event, make_event_id

log = logging.getLogger(__name__)


def normalise_principal(identity: str | None) -> str | None:
    """'alex@corp.example', 'CORP\\alex' and 'arn:aws:iam::1:user/alex' all become 'alex'."""
    if not identity:
        return None
    value = identity.strip().lower()
    value = value.rsplit("/", 1)[-1]  # AWS ARN
    value = value.rsplit("\\", 1)[-1]  # DOMAIN\user
    value = value.split("@", 1)[0]  # email / UPN
    return value or None


def _ts(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_cloudtrail(record: dict) -> Event:
    identity = record.get("userIdentity", {})
    actor = identity.get("userName") or identity.get("arn")
    params = record.get("requestParameters") or {}
    target = params.get("bucketName") or params.get("userName") or params.get("name")
    if params.get("bucketName") and params.get("key"):
        target = f"{params['bucketName']}/{params['key']}"
    return Event(
        event_id=make_event_id("cloudtrail", record),
        timestamp=_ts(record["eventTime"]),
        source="cloudtrail",
        principal=normalise_principal(actor),
        actor=actor,
        action=record["eventName"],
        target=target,
        src_ip=record.get("sourceIPAddress"),
        host=None,
        country=None,
        outcome="failure" if record.get("errorCode") else "success",
        raw=record,
    )


def parse_okta(record: dict) -> Event:
    actor = (record.get("actor") or {}).get("alternateId")
    client = record.get("client") or {}
    targets = record.get("target") or []
    result = ((record.get("outcome") or {}).get("result") or "").upper()
    return Event(
        event_id=make_event_id("okta", record),
        timestamp=_ts(record["published"]),
        source="okta",
        principal=normalise_principal(actor),
        actor=actor,
        action=record["eventType"],
        target=targets[0].get("alternateId") if targets else None,
        src_ip=client.get("ipAddress"),
        host=None,
        country=(client.get("geographicalContext") or {}).get("country"),
        outcome={"SUCCESS": "success", "FAILURE": "failure", "DENY": "failure"}.get(result, "unknown"),
        raw=record,
    )


def parse_endpoint(record: dict) -> Event:
    return Event(
        event_id=make_event_id("endpoint", record),
        timestamp=_ts(record["timestamp"]),
        source="endpoint",
        principal=normalise_principal(record.get("user")),
        actor=record.get("user"),
        action=record["event_type"],
        target=record.get("image"),
        src_ip=record.get("local_ip"),
        host=record.get("host"),
        country=None,
        outcome="success",
        raw=record,
    )


def _records(path: Path) -> Iterable[dict]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonl":
        for line in text.splitlines():
            if line.strip():
                yield json.loads(line)
        return
    data = json.loads(text)
    yield from data.get("Records", []) if isinstance(data, dict) else data


PARSERS = {
    ".cloudtrail.json": parse_cloudtrail,
    ".okta.json": parse_okta,
    ".endpoint.jsonl": parse_endpoint,
}


def load_events(log_dir: Path) -> tuple[list[Event], dict[str, int]]:
    """Loads every supported log file. Malformed records are counted and skipped, never fatal."""
    events: list[Event] = []
    stats = {"files": 0, "records": 0, "skipped": 0}

    for path in sorted(Path(log_dir).iterdir()):
        parser = next((p for suffix, p in PARSERS.items() if path.name.endswith(suffix)), None)
        if parser is None:
            continue
        stats["files"] += 1
        for record in _records(path):
            stats["records"] += 1
            try:
                events.append(parser(record))
            except (KeyError, ValueError, TypeError) as error:
                stats["skipped"] += 1
                log.warning("skipped malformed record in %s: %s", path.name, error)

    events.sort(key=lambda event: (event.timestamp, event.event_id))
    return events, stats
