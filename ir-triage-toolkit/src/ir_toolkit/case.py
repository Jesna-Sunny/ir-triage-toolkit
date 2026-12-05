"""Turns an incident into a case folder: evidence with hashes, case metadata and a handover report.

cases/IR-20261120-a1b2c3/
    case.json              metadata, findings, scope, review status
    evidence/events.jsonl  every related event, normalised and raw
    evidence/manifest.json SHA-256 of each evidence and source file, for chain of custody
    report.md              handover report for the next responder
    ai_summary.md          optional AI draft, never trusted until reviewed
"""

from __future__ import annotations

import getpass
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from ir_toolkit import attack
from ir_toolkit.investigate import Incident
from ir_toolkit.playbooks import PLAYBOOKS


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def case_id(incident: Incident) -> str:
    first = min(f.first_seen for f in incident.findings)
    key = ",".join(sorted(e for f in incident.findings for e in f.event_ids))
    return f"IR-{first:%Y%m%d}-{hashlib.sha256(key.encode()).hexdigest()[:6]}"


def build_case(incident: Incident) -> dict:
    playbook_keys = sorted({f.rule for f in incident.findings})
    return {
        "case_id": case_id(incident),
        "title": incident.title,
        "severity": incident.severity,
        "status": "open",
        "opened_at": _now(),
        "first_suspicious_activity": min(f.first_seen for f in incident.findings).isoformat(),
        "last_suspicious_activity": max(f.last_seen for f in incident.findings).isoformat(),
        "scope": {
            "principals": sorted(incident.scope.principals),
            "ips": sorted(incident.scope.ips),
            "hosts": sorted(incident.scope.hosts),
            "sources": sorted({e.source for e in incident.events}),
        },
        "techniques": sorted({f.technique_id for f in incident.findings}),
        "findings": [f.to_dict() for f in incident.findings],
        "playbooks": playbook_keys,
        "review": {"status": "pending", "reviewer": None, "reviewed_at": None, "note": None},
    }


def write_case(incident: Incident, out_dir: Path, source_files: list[Path]) -> Path:
    case = build_case(incident)
    case_dir = Path(out_dir) / case["case_id"]
    evidence_dir = case_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    events_file = evidence_dir / "events.jsonl"
    events_file.write_text(
        "".join(json.dumps(e.to_dict(), sort_keys=True) + "\n" for e in incident.events), encoding="utf-8"
    )

    manifest = {
        "case_id": case["case_id"],
        "collected_at": _now(),
        "collected_by": getpass.getuser(),
        "evidence": [{"file": "evidence/events.jsonl", "sha256": sha256_file(events_file)}],
        "sources": [{"file": p.name, "sha256": sha256_file(p), "bytes": p.stat().st_size} for p in source_files],
    }
    (evidence_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (case_dir / "case.json").write_text(json.dumps(case, indent=2), encoding="utf-8")
    (case_dir / "report.md").write_text(render_report(case, incident, manifest), encoding="utf-8")
    return case_dir


def verify_evidence(case_dir: Path) -> list[str]:
    """Re-hashes the evidence. Returns the files whose hash no longer matches (tampering or corruption)."""
    manifest = json.loads((case_dir / "evidence" / "manifest.json").read_text(encoding="utf-8"))
    return [item["file"] for item in manifest["evidence"] if sha256_file(case_dir / item["file"]) != item["sha256"]]


def render_report(case: dict, incident: Incident, manifest: dict) -> str:
    lines = [
        f"# {case['case_id']}: {case['title']}",
        "",
        f"**Severity:** {case['severity']}  ",
        f"**Status:** {case['status']}  ",
        f"**Suspicious activity:** {case['first_suspicious_activity']} to {case['last_suspicious_activity']}  ",
        f"**Case opened:** {case['opened_at']}",
        "",
        "## Scope",
        "",
        f"- **Identities:** {', '.join(case['scope']['principals']) or 'none'}",
        f"- **IP addresses:** {', '.join(case['scope']['ips']) or 'none'}",
        f"- **Hosts:** {', '.join(case['scope']['hosts']) or 'none'}",
        f"- **Log sources:** {', '.join(case['scope']['sources'])}",
        "",
        "## What we know (evidence-backed)",
        "",
    ]
    for finding in incident.findings:
        ids = ", ".join(finding.event_ids[:5]) + (" …" if len(finding.event_ids) > 5 else "")
        lines.append(
            f"- **{finding.title}** ({finding.severity}, {finding.first_seen:%H:%M}–{finding.last_seen:%H:%M} UTC): "
            f"{finding.detail}. Evidence: {ids}"
        )

    lines += ["", "## What we don't know yet", ""]
    for key in case["playbooks"]:
        lines += [f"- {question}" for question in PLAYBOOKS[key]["open_questions"]]

    lines += ["", "## MITRE ATT&CK techniques", "", "| Technique | Reference |", "|---|---|"]
    lines += [f"| {attack.describe(t)} | {attack.url(t)} |" for t in case["techniques"]]

    lines += ["", "## Recommended containment", ""]
    lines += [f"- [ ] {step}" for key in case["playbooks"] for step in PLAYBOOKS[key]["containment"]]
    lines += ["", "## Recovery", ""]
    lines += [f"- [ ] {step}" for key in case["playbooks"] for step in PLAYBOOKS[key]["recovery"]]

    involve = sorted({team for key in case["playbooks"] for team in PLAYBOOKS[key]["involve"]})
    lines += ["", "## Who to involve", ""] + [f"- {team}" for team in involve]

    lines += [
        "",
        "## Timeline",
        "",
        "Rows marked ⚑ are evidence for a finding; the rest is surrounding context.",
        "",
        "| | Time (UTC) | Source | Identity | Action | Target | IP / host | Event |",
        "|---|---|---|---|---|---|---|---|",
    ]
    flagged = {event_id for finding in incident.findings for event_id in finding.event_ids}
    for event in incident.events:
        where = event.src_ip or ""
        if event.host:
            where = f"{where} {event.host}".strip()
        mark = "⚑" if event.event_id in flagged else ""
        cells = [
            mark,
            f"{event.timestamp:%Y-%m-%d %H:%M:%S}",
            event.source,
            event.principal or "",
            event.action,
            event.target or "",
            where,
            event.event_id,
        ]
        lines.append("| " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Evidence",
        "",
        f"Collected {manifest['collected_at']} by {manifest['collected_by']}. "
        "Verify integrity with `ir verify <case folder>`.",
        "",
    ]
    lines += [f"- `{item['file']}`: sha256 `{item['sha256']}`" for item in manifest["evidence"]]
    lines += [f"- source `{item['file']}`: sha256 `{item['sha256']}`" for item in manifest["sources"]]

    lines += [
        "",
        "## Handover checklist",
        "",
        "- [ ] Containment steps above assigned to an owner",
        "- [ ] Open questions assigned to an owner",
        "- [ ] Stakeholders above informed of what is known and what is still uncertain",
        "- [ ] Post-incident review scheduled",
        "",
    ]
    return "\n".join(lines)


def record_review(case_dir: Path, reviewer: str, decision: str, note: str | None) -> dict:
    case_file = case_dir / "case.json"
    case = json.loads(case_file.read_text(encoding="utf-8"))
    case["review"] = {"status": decision, "reviewer": reviewer, "reviewed_at": _now(), "note": note}
    case_file.write_text(json.dumps(case, indent=2), encoding="utf-8")
    return case
