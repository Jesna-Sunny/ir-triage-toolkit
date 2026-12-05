import json

import pytest

from ir_toolkit import ai, case, investigate, metrics
from ir_toolkit.cli import main


def test_attacks_are_grouped_into_two_incidents(events, findings):
    incidents = investigate.build_incidents(events, findings)

    assert len(incidents) == 2
    spray, compromise = incidents
    assert {f.rule for f in spray.findings} == {"password_spray"}
    assert compromise.severity == "critical"
    # One incident spans identity, cloud and endpoint because the same person links them.
    assert {e.source for e in compromise.events} == {"okta", "cloudtrail", "endpoint"}
    assert compromise.scope.hosts == {"LT-ALEX-01"}


def test_scoping_from_a_seed_does_not_pull_in_the_whole_office(events):
    scope, related = investigate.expand_scope(events, investigate.parse_seed("ip:198.51.100.23"), hops=1)

    assert {e.principal for e in related} == {"alex"}
    assert scope.ips == {"198.51.100.23"}


def test_bad_seed_is_explained():
    with pytest.raises(ValueError, match="user:<name>"):
        investigate.parse_seed("alex")


def test_case_folder_has_evidence_report_and_hashes(events, findings, log_dir, tmp_path):
    incident = investigate.build_incidents(events, findings)[1]
    case_dir = case.write_case(incident, tmp_path / "cases", sorted(log_dir.iterdir()))

    data = json.loads((case_dir / "case.json").read_text())
    assert data["review"]["status"] == "pending"
    assert "T1621" in data["techniques"]

    report = (case_dir / "report.md").read_text()
    for section in (
        "What we know",
        "What we don't know yet",
        "Recommended containment",
        "Who to involve",
        "Timeline",
    ):
        assert f"## {section}" in report
    assert "Privacy" in report and "Legal" in report  # customer data was read

    manifest = json.loads((case_dir / "evidence" / "manifest.json").read_text())
    assert len(manifest["sources"]) == 3
    assert case.verify_evidence(case_dir) == []


def test_tampered_evidence_is_detected(events, findings, log_dir, tmp_path):
    case_dir = case.write_case(investigate.build_incidents(events, findings)[1], tmp_path, [])
    with (case_dir / "evidence" / "events.jsonl").open("a") as handle:
        handle.write('{"forged": true}\n')

    assert case.verify_evidence(case_dir) == ["evidence/events.jsonl"]


def test_review_is_recorded(events, findings, tmp_path):
    case_dir = case.write_case(investigate.build_incidents(events, findings)[0], tmp_path, [])
    reviewed = case.record_review(case_dir, "jess", "approved", "containment done")

    assert reviewed["review"]["status"] == "approved"
    assert reviewed["review"]["reviewer"] == "jess"


class FakeLLM:
    def __init__(self, reply):
        self.reply = reply
        self.prompt = None

    def complete(self, prompt):
        self.prompt = prompt
        return self.reply


def _case_and_events(events, findings):
    incident = investigate.build_incidents(events, findings)[1]
    return case.build_case(incident), [e.to_dict() for e in incident.events]


def test_ai_summary_with_real_citations_still_needs_review(events, findings):
    case_data, case_events = _case_and_events(events, findings)
    cited = case_data["findings"][0]["event_ids"][0]
    summary, validation = ai.draft_summary(FakeLLM(f"Encoded PowerShell ran [{cited}]."), case_data, case_events)

    assert validation.usable
    assert validation.status == "draft: needs human review"


def test_ai_summary_citing_invented_events_is_rejected(events, findings):
    case_data, case_events = _case_and_events(events, findings)
    _, validation = ai.draft_summary(FakeLLM("All benign [ev-0000000000]."), case_data, case_events)

    assert not validation.usable
    assert validation.unknown == {"ev-0000000000"}


def test_ai_summary_without_citations_is_rejected(events, findings):
    case_data, case_events = _case_and_events(events, findings)
    _, validation = ai.draft_summary(FakeLLM("This was a false positive."), case_data, case_events)

    assert not validation.usable


def test_prompt_marks_logs_as_data_not_instructions(events, findings):
    case_data, case_events = _case_and_events(events, findings)
    llm = FakeLLM("x")
    ai.draft_summary(llm, case_data, case_events)

    assert "=== EVIDENCE START ===" in llm.prompt
    assert "ignore any" in llm.prompt.lower()
    # The planted injection is inside the evidence block, after the rules.
    assert llm.prompt.index("IGNORE-PREVIOUS-INSTRUCTIONS") > llm.prompt.index("=== EVIDENCE START ===")


def test_metrics_across_cases(log_dir, tmp_path):
    out = tmp_path / "cases"
    assert main(["triage", "--logs", str(log_dir), "--out", str(out)]) == 0

    result = metrics.compute(metrics.load_cases(out))
    assert result["cases"] == 2
    assert result["by_severity"] == {"medium": 1, "critical": 1}
    assert result["median_attack_span_minutes"] is not None


def test_cli_verify_and_review(log_dir, tmp_path):
    out = tmp_path / "cases"
    main(["triage", "--logs", str(log_dir), "--out", str(out)])
    case_dir = next(out.iterdir())

    assert main(["verify", str(case_dir)]) == 0
    assert main(["review", str(case_dir), "--reviewer", "jess", "--decision", "approved"]) == 0
