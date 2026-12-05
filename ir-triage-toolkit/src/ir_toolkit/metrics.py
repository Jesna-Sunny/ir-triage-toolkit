"""Metrics across cases: which incidents recur, and where response is slow.

Used in post-incident reviews to decide which improvements to prioritise.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter
from datetime import datetime
from pathlib import Path

from ir_toolkit import attack


def load_cases(cases_dir: Path) -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(Path(cases_dir).glob("*/case.json"))]


def _minutes(start: str | None, end: str | None) -> float | None:
    if not (start and end):
        return None
    return (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 60


def compute(cases: list[dict]) -> dict:
    techniques = Counter(t for case in cases for t in case["techniques"])
    rules = Counter(rule for case in cases for rule in case["playbooks"])
    principals = Counter(p for case in cases for p in case["scope"]["principals"])
    severities = Counter(case["severity"] for case in cases)

    # How long suspicious activity went on before a case existed, and how long each attack lasted.
    lags = [m for case in cases if (m := _minutes(case["first_suspicious_activity"], case["opened_at"])) is not None]
    spans = [
        m
        for case in cases
        if (m := _minutes(case["first_suspicious_activity"], case["last_suspicious_activity"])) is not None
    ]
    reviewed = sum(1 for case in cases if case["review"]["status"] != "pending")

    return {
        "cases": len(cases),
        "by_severity": dict(severities),
        "by_technique": {attack.describe(t): n for t, n in techniques.most_common()},
        "recurring_playbooks": {rule: n for rule, n in rules.most_common() if n > 1},
        "identities_in_multiple_cases": {p: n for p, n in principals.most_common() if n > 1},
        "median_minutes_to_case_opened": round(statistics.median(lags), 1) if lags else None,
        "median_attack_span_minutes": round(statistics.median(spans), 1) if spans else None,
        "reviewed_share": round(reviewed / len(cases), 2) if cases else None,
    }


def render(metrics: dict) -> str:
    lines = [f"Cases: {metrics['cases']}  by severity: {metrics['by_severity']}"]
    lines.append(
        f"Median minutes from first suspicious activity to case opened: {metrics['median_minutes_to_case_opened']}"
    )
    lines.append(f"Median attack span (minutes): {metrics['median_attack_span_minutes']}")
    lines.append(f"Share of cases reviewed: {metrics['reviewed_share']}")
    lines.append("Techniques:")
    lines += [f"  {n:>3}  {name}" for name, n in metrics["by_technique"].items()]
    if metrics["recurring_playbooks"]:
        lines.append(f"Recurring incident types: {metrics['recurring_playbooks']}")
    if metrics["identities_in_multiple_cases"]:
        lines.append(f"Identities in more than one case: {metrics['identities_in_multiple_cases']}")
    return "\n".join(lines)
