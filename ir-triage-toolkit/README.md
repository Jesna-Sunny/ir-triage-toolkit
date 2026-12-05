# IR Triage Toolkit

Incident response automation that takes raw **cloud, identity and endpoint logs**, detects suspicious activity mapped to **MITRE ATT&CK**, groups it into incidents, scopes each one across sources, **collects evidence with SHA-256 hashes**, and writes a **handover report** with playbook-based containment steps. An optional **AI-drafted summary** runs on a local model, is validated against the evidence, and stays a draft until a **human reviewer** approves it.

Pure Python, no dependencies. Built to reduce the manual work in the first hour of an incident: pulling logs together, building a timeline, collecting evidence and writing the handover.

## What it does

```
logs/ (CloudTrail, Okta, EDR)
   │  parse + normalise identities across sources (alex@corp, CORP\alex, arn:…/alex → alex)
   ▼
detections ── 8 rules mapped to ATT&CK techniques, each pointing at the exact events behind it
   │
   ▼
incidents ─── findings that share an identity or IP are one incident; scoping pulls in
   │          related events from every source to build one cross-source timeline
   ▼
cases/IR-20261120-4013b2/
   ├── case.json              severity, scope, techniques, findings, review status
   ├── report.md              handover: what we know / don't know, containment, who to involve, timeline
   ├── evidence/events.jsonl  every related event, normalised + raw
   ├── evidence/manifest.json SHA-256 of evidence and source files (chain of custody)
   └── ai_summary.md          optional AI draft, validated, pending human review
```

| Detection | Source | ATT&CK |
|---|---|---|
| Password spraying | Identity (Okta) | T1110.003 |
| MFA fatigue (push bombing), critical if a push is approved | Identity (Okta) | T1621 |
| Login from a new country | Identity (Okta) | T1078.004 |
| New access key, especially for another identity | Cloud (CloudTrail) | T1098.001 |
| Audit logging stopped or changed | Cloud (CloudTrail) | T1562.008 |
| Bulk download from cloud storage | Cloud (CloudTrail) | T1530 |
| Encoded PowerShell | Endpoint (EDR) | T1059.001 |
| LSASS credential dumping | Endpoint (EDR) | T1003.001 |

## Design choices

- **Evidence over assumptions.** Every finding lists the event IDs it rests on. The report separates *what we know* (with evidence) from *what we don't know yet* (open questions from the playbooks).
- **Cross-boundary correlation.** Identities are normalised across sources, so phishing on a laptop, MFA fatigue in the identity provider and data theft in the cloud show up as **one** incident, not three alerts.
- **Careful scoping.** Scoping pivots one hop by default, so a shared office IP doesn't pull the whole company into a case.
- **Chain of custody.** Evidence and source files are hashed at collection; `ir verify` detects any later change.
- **AI with guardrails.** The model runs locally (Ollama), so incident data stays on the machine. Logs go in as delimited *data*, because attackers can plant text in logs to steer an AI. The sample data includes such a prompt injection in an S3 file name. Output that cites events not in the case, or makes claims without citations, is rejected. Valid output is still only a draft until `ir review` records a human decision.
- **Playbooks as data.** Containment, recovery, open questions and who to involve (Legal, Privacy, Communications when personal data may be affected) live in [`playbooks.py`](src/ir_toolkit/playbooks.py), easy to review in a post-incident review.
- **Metrics for improvement.** `ir metrics` shows recurring incident types, identities in several cases, attack span and time until a case was opened, to help prioritise fixes.

## Run it

Requires Python 3.11+.

```bash
python -m venv .venv
.venv\Scripts\activate                 # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -e ".[dev]"

python -m ir_toolkit.sample_data sample_logs      # a fictional multi-stage attack
ir triage --logs sample_logs --out cases           # → 2 cases: a password spray, and a critical compromise
ir investigate --logs sample_logs --seed ip:198.51.100.23
ir verify cases/<case id>
ir metrics cases

# optional, with Ollama running locally (ollama pull mistral)
ir summarize cases/<case id>
ir review cases/<case id> --reviewer jess --decision approved --note "containment done"

pytest                                             # 30 tests
```

## The sample incident

A fictional attack on 2026-11-20 (all IPs are reserved documentation ranges): a password spray against many accounts; encoded PowerShell and an LSASS dump on Alex's laptop; MFA fatigue until Alex approves a push; a login from a new country; an AWS console login, a new access key for a service account, CloudTrail stopped; and 25 files downloaded from a customer data bucket.
