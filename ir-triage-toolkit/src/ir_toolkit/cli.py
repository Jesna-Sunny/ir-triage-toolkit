"""Command line interface.

ir triage      --logs DIR --out cases/      detect, group into incidents, write one case each
ir investigate --logs DIR --seed user:alex  scope from one indicator and write a case
ir summarize   CASE_DIR [--model mistral]   AI draft summary (local Ollama), validated
ir review      CASE_DIR --reviewer NAME --decision approved|changes_requested
ir verify      CASE_DIR                     re-check evidence hashes
ir metrics     cases/                       recurring incidents and response metrics
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from ir_toolkit import ai, case, detections, investigate, metrics
from ir_toolkit.parsers import PARSERS, load_events

log = logging.getLogger("ir")


def _source_files(log_dir: Path) -> list[Path]:
    return sorted(p for p in log_dir.iterdir() if any(p.name.endswith(s) for s in PARSERS))


def cmd_triage(args) -> int:
    events, stats = load_events(args.logs)
    findings = detections.run_all(events)
    incidents = investigate.build_incidents(events, findings)
    log.info(
        "%d records from %d files (%d skipped), %d findings",
        stats["records"],
        stats["files"],
        stats["skipped"],
        len(findings),
    )
    for incident in incidents:
        case_dir = case.write_case(incident, args.out, _source_files(args.logs))
        print(f"{case_dir.name}  {incident.severity:<8}  {incident.title}  ({len(incident.events)} events)")
    if not incidents:
        print("No findings.")
    return 0


def cmd_investigate(args) -> int:
    events, _ = load_events(args.logs)
    scope, related = investigate.expand_scope(events, investigate.parse_seed(args.seed), hops=args.hops)
    related_ids = {e.event_id for e in related}
    findings = [f for f in detections.run_all(events) if related_ids.intersection(f.event_ids)]
    if not findings:
        print(f"{len(related)} related events, but no detections fired on them.")
        return 0
    incident = investigate.Incident(findings=findings, events=related, scope=scope)
    case_dir = case.write_case(incident, args.out, _source_files(args.logs))
    print(f"{case_dir.name}  {incident.severity}  {len(related)} events, {len(findings)} findings")
    return 0


def cmd_summarize(args) -> int:
    case_data = json.loads((args.case / "case.json").read_text(encoding="utf-8"))
    events = [json.loads(line) for line in (args.case / "evidence" / "events.jsonl").read_text().splitlines()]
    summary, validation = ai.draft_summary(ai.OllamaLLM(model=args.model), case_data, events)
    banner = (
        f"> **AI DRAFT. {validation.status}.** Cited events: {len(validation.cited)}, "
        f"unknown: {sorted(validation.unknown) or 'none'}. Not part of the case until approved with `ir review`.\n\n"
    )
    (args.case / "ai_summary.md").write_text(banner + summary, encoding="utf-8")
    print(validation.status)
    return 0 if validation.usable else 2


def cmd_review(args) -> int:
    reviewed = case.record_review(args.case, args.reviewer, args.decision, args.note)
    print(f"{reviewed['case_id']}: {args.decision} by {args.reviewer}")
    return 0


def cmd_verify(args) -> int:
    changed = case.verify_evidence(args.case)
    if changed:
        print(f"INTEGRITY FAILURE: {', '.join(changed)}")
        return 1
    print("evidence intact")
    return 0


def cmd_metrics(args) -> int:
    result = metrics.compute(metrics.load_cases(args.cases))
    print(json.dumps(result, indent=2) if args.json else metrics.render(result))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ir", description="Incident response triage toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("triage", help="detect, group and write cases")
    p.add_argument("--logs", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("cases"))
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("investigate", help="scope from one indicator")
    p.add_argument("--logs", type=Path, required=True)
    p.add_argument("--seed", required=True, help="user:<name>, ip:<address> or host:<name>")
    p.add_argument("--hops", type=int, default=1)
    p.add_argument("--out", type=Path, default=Path("cases"))
    p.set_defaults(func=cmd_investigate)

    p = sub.add_parser("summarize", help="AI draft summary with a local model")
    p.add_argument("case", type=Path)
    p.add_argument("--model", default="mistral")
    p.set_defaults(func=cmd_summarize)

    p = sub.add_parser("review", help="record a human review decision")
    p.add_argument("case", type=Path)
    p.add_argument("--reviewer", required=True)
    p.add_argument("--decision", choices=["approved", "changes_requested"], required=True)
    p.add_argument("--note")
    p.set_defaults(func=cmd_review)

    p = sub.add_parser("verify", help="check evidence hashes")
    p.add_argument("case", type=Path)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("metrics", help="metrics across cases")
    p.add_argument("cases", type=Path)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_metrics)
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
