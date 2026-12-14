"""Automated unit and dataset-acceptance tests for `src.threshold_detector` (Stage 3).

Validates Project 6's first mandatory detection rule (`RULE-BF-01`):
    - Single failed login below threshold (TC-01)
    - Repeated failures within rolling window (TC-02)
    - Failures spaced outside rolling window (TC-03)
    - Separate source IP grouping (TC-06)
    - Separate username grouping (TC-08)
    - Invalid-user and successful-login filtering
    - Exact inclusive window boundary (300s vs 301s)
    - Unordered input sorting and input list immutability
    - Duplicate-alert prevention (burst consolidation vs separated bursts)
    - Deterministic alert generation and original evidence preservation
    - Ground-truth validation across all four Stage 1 synthetic datasets
"""

from datetime import datetime, timedelta
import random

import pytest

from src.config import SYNTHETIC_DATA_DIR, create_detection_config
from src.models import AUTH_FAILURE, AUTH_SUCCESS, AuthResult, DetectionConfig, ParsedSSHEvent
from src.parser import parse_log_file
from src.threshold_detector import (
    THRESHOLD_ALERT_SEVERITY,
    THRESHOLD_RULE_ID,
    detect_threshold_breaches,
    group_failed_events,
)


def _make_event(
    line_number: int,
    offset_seconds: int,
    source_ip: str = "198.51.100.10",
    username: str = "app_user",
    result: AuthResult = AUTH_FAILURE,
    is_invalid_user: bool = False,
) -> ParsedSSHEvent:
    """Create a deterministic fictional offline `ParsedSSHEvent` for unit tests."""
    base_time = datetime(2026, 11, 14, 9, 0, 0)
    ts = base_time + timedelta(seconds=offset_seconds)
    action = "Failed password" if result == AUTH_FAILURE else "Accepted password"
    inv_part = "invalid user " if (result == AUTH_FAILURE and is_invalid_user) else ""
    raw_line = (
        f"{ts.strftime('%b %d %H:%M:%S')} lab-ssh-01 sshd[{10000 + line_number}]: "
        f"{action} for {inv_part}{username} from {source_ip} port {50000 + line_number} ssh2"
    )
    return ParsedSSHEvent(
        line_number=line_number,
        raw_line=raw_line,
        timestamp=ts,
        source_ip=source_ip,
        username=username,
        result=result,
        is_invalid_user=is_invalid_user,
    )


# ---------------------------------------------------------------------------
# Mandatory Scenario Unit Tests (TC-01, TC-02, TC-03, TC-06, TC-08)
# ---------------------------------------------------------------------------


def test_single_failed_login_does_not_trigger_alert_tc01() -> None:
    """TC-01: A single failed authentication attempt must not trigger an alert."""
    events = [_make_event(line_number=1, offset_seconds=0)]
    alerts = detect_threshold_breaches(events, create_detection_config(5, 5, 2026))
    assert alerts == []


def test_repeated_failures_within_window_trigger_alert_tc02() -> None:
    """TC-02: Five failed logins within 5 minutes trigger an explainable Alert with raw evidence."""
    events = [_make_event(line_number=i, offset_seconds=(i - 1) * 15) for i in range(1, 6)]
    config = create_detection_config(failure_threshold=5, window_minutes=5, reference_year=2026)

    alerts = detect_threshold_breaches(events, config)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_id == "BF-0001"
    assert alert.rule_id == THRESHOLD_RULE_ID
    assert alert.severity == THRESHOLD_ALERT_SEVERITY
    assert alert.source_ip == "198.51.100.10"
    assert alert.username == "app_user"
    assert alert.failure_count == 5
    assert alert.threshold == 5
    assert alert.window_minutes == 5
    assert alert.first_seen == events[0].timestamp
    assert alert.last_seen == events[-1].timestamp
    assert alert.evidence_events == events
    assert "indicator for investigation" in alert.explanation
    assert "educational baseline" in alert.explanation


def test_failures_outside_window_do_not_trigger_alert_tc03() -> None:
    """TC-03: Five failures spaced 3 minutes apart (max 2 in any 5m window) must not trigger."""
    events = [_make_event(line_number=i, offset_seconds=(i - 1) * 180) for i in range(1, 6)]
    alerts = detect_threshold_breaches(events, create_detection_config(5, 5, 2026))
    assert alerts == []


def test_separate_source_ip_grouping_tc06() -> None:
    """TC-06: Failures targeting the same user from two distinct IPs must stay separate."""
    ip_a_events = [
        _make_event(line_number=i, offset_seconds=i * 5, source_ip="198.51.100.31", username="db_maint")
        for i in range(1, 4)
    ]
    ip_b_events = [
        _make_event(line_number=i + 3, offset_seconds=i * 6, source_ip="198.51.100.32", username="db_maint")
        for i in range(1, 4)
    ]
    combined = ip_a_events + ip_b_events

    assert detect_threshold_breaches(combined, create_detection_config(5, 5, 2026)) == []

    strict_alerts = detect_threshold_breaches(combined, create_detection_config(3, 5, 2026))
    assert len(strict_alerts) == 2
    assert {a.source_ip for a in strict_alerts} == {"198.51.100.31", "198.51.100.32"}


def test_separate_username_grouping_tc08() -> None:
    """TC-08: Failures from one IP targeting two distinct usernames must stay separate."""
    user_a = [
        _make_event(line_number=i, offset_seconds=i * 5, source_ip="203.0.113.70", username="audit_reader")
        for i in range(1, 4)
    ]
    user_b = [
        _make_event(line_number=i + 3, offset_seconds=i * 6, source_ip="203.0.113.70", username="test_account")
        for i in range(1, 4)
    ]
    combined = user_a + user_b

    assert detect_threshold_breaches(combined, create_detection_config(5, 5, 2026)) == []

    strict_alerts = detect_threshold_breaches(combined, create_detection_config(3, 5, 2026))
    assert len(strict_alerts) == 2
    assert {a.username for a in strict_alerts} == {"audit_reader", "test_account"}


# ---------------------------------------------------------------------------
# Event Types, Window Boundaries, Configuration & Edge-Case Tests
# ---------------------------------------------------------------------------


def test_invalid_user_failures_trigger_and_note_account_context() -> None:
    """Invalid-user failures count toward (source_ip, username) thresholds and note invalid user."""
    events = [
        _make_event(
            line_number=i,
            offset_seconds=i * 10,
            source_ip="198.51.100.88",
            username="guest_temp",
            result=AUTH_FAILURE,
            is_invalid_user=True,
        )
        for i in range(1, 6)
    ]
    alerts = detect_threshold_breaches(events)
    assert len(alerts) == 1
    assert alerts[0].username == "guest_temp"
    assert "non-existent/invalid username 'guest_temp'" in alerts[0].explanation


def test_successful_authentication_events_are_ignored_by_threshold_rule() -> None:
    """Successful logins must never be counted as failures by the threshold detector."""
    four_failures = [_make_event(line_number=i, offset_seconds=i * 10, result=AUTH_FAILURE) for i in range(1, 5)]
    six_successes = [
        _make_event(line_number=i + 4, offset_seconds=(i + 4) * 10, result=AUTH_SUCCESS)
        for i in range(1, 7)
    ]
    assert detect_threshold_breaches(six_successes) == []
    assert detect_threshold_breaches(four_failures + six_successes) == []


def test_empty_input_and_invalid_config_type_handling() -> None:
    """Empty inputs return [] safely, while non-DetectionConfig objects raise TypeError."""
    assert detect_threshold_breaches([]) == []
    assert group_failed_events([]) == {}

    with pytest.raises(TypeError, match="DetectionConfig"):
        detect_threshold_breaches([], config="invalid")  # type: ignore[arg-type]


def test_exact_rolling_window_boundary_inclusive_300s_vs_301s() -> None:
    """Events exactly 300s apart fit inside a 5-minute inclusive window; 301s evicts the first."""
    # Offsets 0, 60, 120, 180, 300 -> span == 300s (exactly 5 minutes) -> triggers!
    at_boundary = [
        _make_event(1, 0),
        _make_event(2, 60),
        _make_event(3, 120),
        _make_event(4, 180),
        _make_event(5, 300),
    ]
    boundary_alerts = detect_threshold_breaches(at_boundary, create_detection_config(5, 5, 2026))
    assert len(boundary_alerts) == 1
    assert boundary_alerts[0].failure_count == 5

    # Offsets 0, 60, 120, 180, 301 -> at t=301s, t=0s is 301s old (> 300s) and evicted -> 4 in window!
    just_past_boundary = [
        _make_event(1, 0),
        _make_event(2, 60),
        _make_event(3, 120),
        _make_event(4, 180),
        _make_event(5, 301),
    ]
    assert detect_threshold_breaches(just_past_boundary, create_detection_config(5, 5, 2026)) == []


def test_duplicate_alert_prevention_and_separate_burst_splitting() -> None:
    """Continuous burst consolidates into 1 alert; second burst after quiet gap creates 2nd alert."""
    # Burst 1: 8 rapid failures within 35 seconds -> consolidated into 1 alert with 8 events
    burst_1 = [_make_event(line_number=i, offset_seconds=(i - 1) * 5) for i in range(1, 9)]
    single_burst_alerts = detect_threshold_breaches(burst_1, create_detection_config(5, 5, 2026))
    assert len(single_burst_alerts) == 1
    assert single_burst_alerts[0].failure_count == 8
    assert [ev.line_number for ev in single_burst_alerts[0].evidence_events] == list(range(1, 9))

    # Burst 2: 5 rapid failures 25 minutes later (1500s..1520s) for the exact same (IP, username)
    burst_2 = [_make_event(line_number=i + 8, offset_seconds=1500 + (i - 1) * 5) for i in range(1, 6)]
    two_burst_alerts = detect_threshold_breaches(burst_1 + burst_2, create_detection_config(5, 5, 2026))
    assert len(two_burst_alerts) == 2
    assert two_burst_alerts[0].alert_id == "BF-0001"
    assert two_burst_alerts[0].failure_count == 8
    assert two_burst_alerts[1].alert_id == "BF-0002"
    assert two_burst_alerts[1].failure_count == 5
    assert [ev.line_number for ev in two_burst_alerts[1].evidence_events] == [9, 10, 11, 12, 13]


def test_unordered_input_immutability_and_determinism() -> None:
    """Shuffled inputs produce identical sorted alerts without mutating the caller's list."""
    ordered = [
        _make_event(line_number=i, offset_seconds=i * 10, source_ip="198.51.100.10", username="user_a")
        for i in range(1, 7)
    ] + [
        _make_event(line_number=i + 10, offset_seconds=500 + i * 10, source_ip="203.0.113.40", username="user_b")
        for i in range(1, 6)
    ]

    shuffled = list(ordered)
    rng = random.Random(2026)
    rng.shuffle(shuffled)
    snapshot_before = list(shuffled)
    ids_before = [id(ev) for ev in shuffled]

    expected_alerts = detect_threshold_breaches(ordered)
    actual_alerts = detect_threshold_breaches(shuffled)

    # Caller's list order and element identities must remain completely untouched.
    assert shuffled == snapshot_before
    assert [id(ev) for ev in shuffled] == ids_before

    # Results must be completely deterministic regardless of input permutation.
    assert actual_alerts == expected_alerts
    assert len(actual_alerts) == 2


def test_configurable_settings_change_alert_counts_predictably() -> None:
    """Verify changing threshold and window_minutes on ssh_mixed_realistic.log matches ground truth."""
    parsed = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_mixed_realistic.log", reference_year=2026)

    strict_alerts = detect_threshold_breaches(parsed.events, DetectionConfig(3, 5, 2026))
    baseline_alerts = detect_threshold_breaches(parsed.events, DetectionConfig(5, 5, 2026))
    relaxed_alerts = detect_threshold_breaches(parsed.events, DetectionConfig(8, 5, 2026))
    wide_window_alerts = detect_threshold_breaches(parsed.events, DetectionConfig(3, 10, 2026))

    assert len(strict_alerts) == 3
    assert len(baseline_alerts) == 2
    assert len(relaxed_alerts) == 0
    assert len(wide_window_alerts) == 4


# ---------------------------------------------------------------------------
# Stage 1 Provisional Synthetic Dataset Acceptance Criteria (# 7)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "expected_alert_count", "expected_evidence_lines"),
    [
        ("ssh_benign_only.log", 0, []),
        ("ssh_bruteforce_seq.log", 2, [[1, 2, 3, 4, 5, 6], [12, 13, 14, 15, 16]]),
        ("ssh_malformed_edge.log", 0, []),
        ("ssh_mixed_realistic.log", 2, [[7, 8, 9, 10, 11, 12, 13], [28, 29, 30, 31, 32]]),
    ],
)
def test_synthetic_datasets_match_expected_threshold_alerts(
    filename: str,
    expected_alert_count: int,
    expected_evidence_lines: list[list[int]],
) -> None:
    """Verify baseline (5 / 5m) threshold alerts and exact supporting raw lines across all 4 fixtures."""
    dataset_path = SYNTHETIC_DATA_DIR / filename
    raw_file_lines = dataset_path.read_text(encoding="utf-8").splitlines()

    parsed = parse_log_file(dataset_path, reference_year=2026)
    alerts = detect_threshold_breaches(parsed.events, create_detection_config(5, 5, 2026))

    assert len(alerts) == expected_alert_count
    assert [[ev.line_number for ev in alert.evidence_events] for alert in alerts] == expected_evidence_lines

    # Verify every evidence event preserves the exact original log line from disk.
    for alert in alerts:
        assert alert.failure_count == len(alert.evidence_events)
        for ev in alert.evidence_events:
            assert ev.raw_line == raw_file_lines[ev.line_number - 1]
