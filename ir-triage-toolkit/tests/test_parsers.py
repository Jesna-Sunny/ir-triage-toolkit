import pytest

from ir_toolkit.parsers import load_events, normalise_principal


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("alex@corp.example", "alex"),
        ("CORP\\Alex", "alex"),
        ("arn:aws:iam::111122223333:user/alex", "alex"),
        ("  ALEX ", "alex"),
        (None, None),
        ("", None),
    ],
)
def test_one_identity_across_sources(raw, expected):
    assert normalise_principal(raw) == expected


def test_loads_all_sources_and_skips_malformed_records(log_dir):
    events, stats = load_events(log_dir)

    assert stats["files"] == 3
    assert stats["skipped"] == 1
    assert {e.source for e in events} == {"okta", "cloudtrail", "endpoint"}
    assert [e.timestamp for e in events] == sorted(e.timestamp for e in events)


def test_event_ids_are_stable(log_dir):
    first, _ = load_events(log_dir)
    second, _ = load_events(log_dir)
    assert [e.event_id for e in first] == [e.event_id for e in second]
    assert len({e.event_id for e in first}) == len(first)


def test_okta_outcomes_and_geo_are_normalised(events):
    denied = [e for e in events if e.source == "okta" and e.raw["outcome"]["result"] == "DENY"]
    assert denied and all(e.outcome == "failure" for e in denied)
    assert {e.country for e in denied} == {"Netherlands"}
