"""Detection rules. Each rule returns Findings that point at the exact events behind them,
so every alert can be checked against evidence rather than taken on trust."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta

from ir_toolkit.models import Event, Finding

Rule = Callable[[list[Event]], list[Finding]]

MFA_PUSH_THRESHOLD = 5
MFA_WINDOW = timedelta(minutes=10)
SPRAY_USER_THRESHOLD = 5
SPRAY_WINDOW = timedelta(minutes=15)
BULK_READ_THRESHOLD = 20
BULK_READ_WINDOW = timedelta(minutes=10)

ENCODED_POWERSHELL = re.compile(r"powershell(\.exe)?\b.*\s-(e|enc|encodedcommand)\s", re.IGNORECASE)
LSASS_DUMP = re.compile(r"(procdump|comsvcs\.dll.*minidump|sekurlsa).*lsass|lsass.*\.dmp", re.IGNORECASE)


def _finding(rule, title, severity, technique, events: list[Event], detail: str) -> Finding:
    principals = [e.principal for e in events if e.principal]
    return Finding(
        rule=rule,
        title=title,
        severity=severity,
        technique_id=technique,
        principal=Counter(principals).most_common(1)[0][0] if principals else None,
        src_ips=tuple(sorted({e.src_ip for e in events if e.src_ip})),
        event_ids=tuple(e.event_id for e in events),
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        detail=detail,
    )


def _windows(events: list[Event], window: timedelta) -> list[list[Event]]:
    """Groups time-sorted events into bursts where each event is within `window` of the burst start."""
    bursts: list[list[Event]] = []
    for event in events:
        if bursts and event.timestamp - bursts[-1][0].timestamp <= window:
            bursts[-1].append(event)
        else:
            bursts.append([event])
    return bursts


def mfa_fatigue(events: list[Event]) -> list[Finding]:
    """Many rejected MFA pushes for one user in a short time: an attacker hoping the user taps 'approve'."""
    findings = []
    pushes = defaultdict(list)
    for event in events:
        if event.source == "okta" and event.action == "system.push.send_factor_verify_push" and event.principal:
            pushes[event.principal].append(event)

    for principal, user_pushes in pushes.items():
        for burst in _windows(user_pushes, MFA_WINDOW):
            denied = [e for e in burst if e.outcome == "failure"]
            if len(denied) < MFA_PUSH_THRESHOLD:
                continue
            accepted = [e for e in burst if e.outcome == "success"]
            severity = "critical" if accepted else "high"
            detail = f"{len(denied)} MFA pushes denied within {MFA_WINDOW.seconds // 60} minutes"
            detail += ", then one was approved" if accepted else ""
            findings.append(
                _finding("mfa_fatigue", f"MFA fatigue against {principal}", severity, "T1621", burst, detail)
            )
    return findings


def password_spray(events: list[Event]) -> list[Finding]:
    """One IP failing to log in as many different users: guessing a common password across accounts."""
    findings = []
    failures = defaultdict(list)
    for event in events:
        if event.source == "okta" and event.action == "user.session.start" and event.outcome == "failure":
            failures[event.src_ip].append(event)

    for ip, ip_failures in failures.items():
        for burst in _windows(ip_failures, SPRAY_WINDOW):
            users = {e.principal for e in burst}
            if len(users) >= SPRAY_USER_THRESHOLD:
                finding = _finding(
                    "password_spray",
                    f"Password spray from {ip}",
                    "medium",
                    "T1110.003",
                    burst,
                    f"{len(burst)} failed logins across {len(users)} accounts",
                )
                # A spray targets many people; no single principal owns it.
                findings.append(replace(finding, principal=None))
    return findings


def login_from_new_country(events: list[Event]) -> list[Finding]:
    """A successful login from a country this user has never logged in from before."""
    findings = []
    seen: dict[str, set[str]] = defaultdict(set)
    for event in events:
        if not (event.source == "okta" and event.action == "user.session.start" and event.outcome == "success"):
            continue
        if not (event.principal and event.country):
            continue
        known = seen[event.principal]
        if known and event.country not in known:
            findings.append(
                _finding(
                    "new_country_login",
                    f"{event.principal} logged in from a new country ({event.country})",
                    "medium",
                    "T1078.004",
                    [event],
                    f"previously seen from: {', '.join(sorted(known))}",
                )
            )
        known.add(event.country)
    return findings


def cloud_access_key_created(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if event.source == "cloudtrail" and event.action == "CreateAccessKey" and event.outcome == "success":
            for_other = event.target and event.target.lower() != (event.principal or "")
            findings.append(
                _finding(
                    "cloud_access_key_created",
                    f"New cloud access key for {event.target or event.principal}",
                    "high" if for_other else "medium",
                    "T1098.001",
                    [event],
                    f"created by {event.actor}" + (" for a different identity" if for_other else ""),
                )
            )
    return findings


def cloud_logging_disabled(events: list[Event]) -> list[Finding]:
    impairing = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}
    return [
        _finding(
            "cloud_logging_disabled",
            f"Cloud audit logging changed: {event.action} on {event.target}",
            "high",
            "T1562.008",
            [event],
            "audit logging was stopped or reduced, which hides later activity",
        )
        for event in events
        if event.source == "cloudtrail" and event.action in impairing and event.outcome == "success"
    ]


def bulk_storage_read(events: list[Event]) -> list[Finding]:
    findings = []
    reads = defaultdict(list)
    for event in events:
        if event.source == "cloudtrail" and event.action == "GetObject" and event.outcome == "success":
            reads[event.principal].append(event)

    for principal, user_reads in reads.items():
        for burst in _windows(user_reads, BULK_READ_WINDOW):
            if len(burst) >= BULK_READ_THRESHOLD:
                buckets = sorted({(e.target or "").split("/")[0] for e in burst})
                findings.append(
                    _finding(
                        "bulk_storage_read",
                        f"Bulk download from cloud storage by {principal}",
                        "high",
                        "T1530",
                        burst,
                        f"{len(burst)} objects read from {', '.join(buckets)} "
                        f"within {BULK_READ_WINDOW.seconds // 60} minutes",
                    )
                )
    return findings


def suspicious_endpoint_commands(events: list[Event]) -> list[Finding]:
    findings = []
    for event in events:
        if event.source != "endpoint":
            continue
        command = event.raw.get("command_line", "")
        if LSASS_DUMP.search(command):
            findings.append(
                _finding(
                    "lsass_dump",
                    f"Credential dumping on {event.host}",
                    "critical",
                    "T1003.001",
                    [event],
                    "process memory of lsass.exe was dumped, exposing stored credentials",
                )
            )
        elif ENCODED_POWERSHELL.search(command + " "):
            findings.append(
                _finding(
                    "encoded_powershell",
                    f"Encoded PowerShell on {event.host}",
                    "high",
                    "T1059.001",
                    [event],
                    "PowerShell ran a base64-encoded command, a common way to hide what it does",
                )
            )
    return findings


RULES: list[Rule] = [
    mfa_fatigue,
    password_spray,
    login_from_new_country,
    cloud_access_key_created,
    cloud_logging_disabled,
    bulk_storage_read,
    suspicious_endpoint_commands,
]


def run_all(events: list[Event]) -> list[Finding]:
    findings = [finding for rule in RULES for finding in rule(events)]
    return sorted(findings, key=lambda f: (f.first_seen, f.rule))
