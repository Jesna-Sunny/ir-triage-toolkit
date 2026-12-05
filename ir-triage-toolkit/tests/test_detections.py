from datetime import UTC, datetime, timedelta

from ir_toolkit import detections
from ir_toolkit.models import Event, make_event_id


def _okta_event(minute, user, ip, action, outcome, country="Sweden"):
    raw = {"user": user, "minute": minute, "ip": ip, "action": action, "outcome": outcome}
    return Event(
        event_id=make_event_id("okta", raw),
        timestamp=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=minute),
        source="okta",
        principal=user,
        actor=f"{user}@corp.example",
        action=action,
        target=None,
        src_ip=ip,
        host=None,
        country=country,
        outcome=outcome,
        raw=raw,
    )


def test_sample_attack_triggers_every_technique(findings):
    assert {f.technique_id for f in findings} == {
        "T1110.003",
        "T1003.001",
        "T1059.001",
        "T1621",
        "T1078.004",
        "T1098.001",
        "T1562.008",
        "T1530",
    }


def test_every_finding_points_at_real_events(events, findings):
    ids = {e.event_id for e in events}
    for finding in findings:
        assert finding.event_ids
        assert set(finding.event_ids) <= ids


def test_mfa_fatigue_is_critical_once_a_push_is_approved(findings):
    mfa = next(f for f in findings if f.rule == "mfa_fatigue")
    assert mfa.severity == "critical"
    assert mfa.principal == "alex"
    assert "then one was approved" in mfa.detail


def test_few_denied_pushes_are_not_fatigue():
    pushes = [_okta_event(m, "kim", "192.0.2.1", "system.push.send_factor_verify_push", "failure") for m in range(4)]
    assert detections.mfa_fatigue(pushes) == []


def test_denied_pushes_spread_out_are_not_one_burst():
    pushes = [
        _okta_event(m * 30, "kim", "192.0.2.1", "system.push.send_factor_verify_push", "failure") for m in range(6)
    ]
    assert detections.mfa_fatigue(pushes) == []


def test_password_spray_needs_many_different_users():
    same_user = [_okta_event(m, "kim", "203.0.113.9", "user.session.start", "failure") for m in range(10)]
    many_users = [_okta_event(m, f"user{m}", "203.0.113.9", "user.session.start", "failure") for m in range(6)]

    assert detections.password_spray(same_user) == []
    [spray] = detections.password_spray(many_users)
    assert spray.principal is None
    assert spray.src_ips == ("203.0.113.9",)


def test_new_country_needs_a_known_baseline():
    first_ever = [_okta_event(0, "kim", "192.0.2.1", "user.session.start", "success", country="Norway")]
    assert detections.login_from_new_country(first_ever) == []

    travel = first_ever + [_okta_event(60, "kim", "192.0.2.9", "user.session.start", "success", country="Japan")]
    [finding] = detections.login_from_new_country(travel)
    assert "Japan" in finding.title


def test_endpoint_rules_catch_both_command_styles(findings):
    rules = {f.rule for f in findings if f.technique_id in {"T1059.001", "T1003.001"}}
    assert rules == {"encoded_powershell", "lsass_dump"}


def test_bulk_read_and_key_for_another_identity(findings):
    bulk = next(f for f in findings if f.rule == "bulk_storage_read")
    key = next(f for f in findings if f.rule == "cloud_access_key_created")
    assert len(bulk.event_ids) == 25
    assert key.severity == "high"
    assert "different identity" in key.detail
