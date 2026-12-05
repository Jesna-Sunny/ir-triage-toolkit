"""Scoping: from findings to incidents, and from a seed indicator to everything related.

Findings that share an identity or IP are grouped into one incident. Scoping then pivots
on those identities, IPs and hosts to pull in related events from every source, which is
how an attack that crosses from identity to cloud to endpoint shows up as one timeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ir_toolkit.models import Event, Finding, max_severity


@dataclass
class Scope:
    principals: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)

    def matches(self, event: Event) -> bool:
        return (
            (event.principal is not None and event.principal in self.principals)
            or (event.src_ip is not None and event.src_ip in self.ips)
            or (event.host is not None and event.host in self.hosts)
        )

    def absorb(self, event: Event) -> None:
        if event.principal:
            self.principals.add(event.principal)
        if event.src_ip:
            self.ips.add(event.src_ip)
        if event.host:
            self.hosts.add(event.host)


@dataclass
class Incident:
    findings: list[Finding]
    events: list[Event]
    scope: Scope

    @property
    def severity(self) -> str:
        return max_severity([f.severity for f in self.findings])

    @property
    def title(self) -> str:
        top = max(self.findings, key=lambda f: {"low": 0, "medium": 1, "high": 2, "critical": 3}[f.severity])
        return top.title


def group_findings(findings: list[Finding]) -> list[list[Finding]]:
    """Union-find over shared principals and IPs: connected findings are one incident."""
    parent = list(range(len(findings)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for index, finding in enumerate(findings):
        keys = [f"ip:{ip}" for ip in finding.src_ips]
        if finding.principal:
            keys.append(f"user:{finding.principal}")
        for key in keys:
            if key in owner:
                parent[root(index)] = root(owner[key])
            else:
                owner[key] = index

    groups: dict[int, list[Finding]] = {}
    for index, finding in enumerate(findings):
        groups.setdefault(root(index), []).append(finding)
    return list(groups.values())


def expand_scope(events: list[Event], seed: Scope, hops: int = 2) -> tuple[Scope, list[Event]]:
    """Follows identities, IPs and hosts outwards from the seed, `hops` steps at most."""
    scope = Scope(set(seed.principals), set(seed.ips), set(seed.hosts))
    related = [event for event in events if scope.matches(event)]
    for _ in range(hops - 1):
        for event in related:
            scope.absorb(event)
        widened = [event for event in events if scope.matches(event)]
        if len(widened) == len(related):
            break
        related = widened
    return scope, related


def seed_from_findings(findings: list[Finding], events_by_id: dict[str, Event]) -> Scope:
    scope = Scope()
    for finding in findings:
        if finding.principal:
            scope.principals.add(finding.principal)
        scope.ips.update(finding.src_ips)
        for event_id in finding.event_ids:
            host = events_by_id[event_id].host
            if host:
                scope.hosts.add(host)
    return scope


def parse_seed(text: str) -> Scope:
    """'user:alex', 'ip:198.51.100.23' or 'host:LT-ALEX-01'."""
    kind, _, value = text.partition(":")
    if not value:
        raise ValueError(f"seed must look like user:<name>, ip:<address> or host:<name>, not {text!r}")
    scope = Scope()
    {"user": scope.principals, "ip": scope.ips, "host": scope.hosts}[kind].add(
        value.lower() if kind == "user" else value
    )
    return scope


def build_incidents(events: list[Event], findings: list[Finding], hops: int = 1) -> list[Incident]:
    """One incident per group of connected findings, with its related events across all sources.

    One hop by default: wide enough to link identity, cloud and endpoint activity, narrow
    enough that one shared office IP doesn't pull in the whole company.
    """
    events_by_id = {event.event_id: event for event in events}
    incidents = []
    for group in group_findings(findings):
        scope, related = expand_scope(events, seed_from_findings(group, events_by_id), hops=hops)
        incidents.append(Incident(findings=group, events=related, scope=scope))
    return sorted(incidents, key=lambda i: min(f.first_seen for f in i.findings))
