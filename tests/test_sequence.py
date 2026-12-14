"""Automated unit, integration, and dataset-acceptance tests for `src.sequence_detector` (Stage 4).

Validates Project 6's second mandatory detection rule (`RULE-SEQ-02`):
    - Qualifying success-after-repeated-failures sequence (TC-04)
    - Normal standalone successful logins & below-threshold retries
    - Failure-only bursts without subsequent successful login
    - Independent source IP and username grouping isolation
    - Inclusive rolling-window boundaries (300s vs 301s) and configurable settings
    - Chronological sorting, same-second line-number tie-breaking, and immutability
    - Duplicate-alert prevention & post-login failure-streak reset
    - HIGH severity classification, original raw evidence (including the SUCCESS line)
    - Non-destructive coexistence with `src.threshold_detector` across all 4 fixtures
"""

from datetime import datetime, timedelta
import random

import pytest

from src.config import SYNTHETIC_DATA_DIR, create_detection_config
from src.models import AUTH_FAILURE, AUTH_SUCCESS, AuthResult, DetectionConfig, ParsedSSHEvent
from src.parser import parse_log_file
from src.sequence_detector import (
    SEQUENCE_ALERT_SEVERITY,
    SEQUENCE_RULE_ID,
    combine_alerts,
    detect_success_after_failures,
    group_events_by_actor,
)
from src.threshold_detector import THRESHOLD_ALERT_SEVERITY, THRESHOLD_RULE_ID, detect_threshold_breaches


def _make_event(
    line_number: int,
    offset_seconds: int,
    source_ip: str = "203.0.113.40",
    username: str = "deploy_bot",
    result: AuthResult = AUTH_FAILURE,
    is_invalid_user: bool = False,
) -> ParsedSSHEvent:
    """Create a deterministic fictional offline `ParsedSSHEvent` for unit tests."""
    base_time = datetime(2026, 11, 14, 10, 0, 0)
    ts = base_time + timedelta(seconds=offset_seconds)
    action = "Failed password" if result == AUTH_FAILURE else "Accepted password"
    inv_part = "invalid user " if (result == AUTH_FAILURE and is_invalid_user) else ""
    raw_line = (
        f"{ts.strftime('%b %d %H:%M:%S')} lab-ssh-01 sshd[{20000 + line_number}]: "
        f"{action} for {inv_part}{username} from {source_ip} port {54000 + line_number} ssh2"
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
# Core Sequence Rule Unit Tests (TC-04 & Negative Controls)
# ---------------------------------------------------------------------------


def test_qualifying_success_after_repeated_failures_triggers_high_alert_tc04() -> None:
    """TC-04: Five in-window failures followed by a success trigger a HIGH Alert with all 6 lines."""
    failures = [_make_event(line_number=i, offset_seconds=i * 5, result=AUTH_FAILURE) for i in range(1, 6)]
    success = _make_event(line_number=6, offset_seconds=45, result=AUTH_SUCCESS)
    events = [*failures, success]

    alerts = detect_success_after_failures(events, create_detection_config(5, 5, 2026))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_id == "SEQ-0001"
    assert alert.rule_id == SEQUENCE_RULE_ID
    assert alert.severity == SEQUENCE_ALERT_SEVERITY == "HIGH"
    assert alert.source_ip == "203.0.113.40"
    assert alert.username == "deploy_bot"
    assert alert.failure_count == 5
    assert alert.threshold == 5
    assert alert.window_minutes == 5
    assert alert.first_seen == failures[0].timestamp
    assert alert.last_seen == success.timestamp
    # Evidence must include all 5 preceding failures AND the culminating successful login.
    assert alert.evidence_events == events
    assert alert.evidence_events[-1] == success
    assert alert.evidence_events[-1].result == AUTH_SUCCESS
    assert "high-priority indicator for investigation" in alert.explanation
    assert "not definitive proof" in alert.explanation


def test_normal_successful_authentication_does_not_trigger() -> None:
    """Standalone accepted logins or logins after fewer than threshold failures must not trigger."""
    standalone_success = [_make_event(line_number=1, offset_seconds=0, result=AUTH_SUCCESS)]
    assert detect_success_after_failures(standalone_success) == []

    four_fails_then_success = [
        *[_make_event(line_number=i, offset_seconds=i * 10, result=AUTH_FAILURE) for i in range(1, 5)],
        _make_event(line_number=5, offset_seconds=60, result=AUTH_SUCCESS),
    ]
    assert detect_success_after_failures(four_fails_then_success) == []


def test_failure_only_records_do_not_trigger_sequence_alert() -> None:
    """Repeated failures without a subsequent successful login must produce 0 sequence alerts."""
    ten_failures = [_make_event(line_number=i, offset_seconds=i * 5, result=AUTH_FAILURE) for i in range(1, 11)]
    assert detect_success_after_failures(ten_failures) == []


def test_independent_source_ip_and_username_grouping() -> None:
    """Failures from one IP or user must never trigger on a success from a different IP or user."""
    five_failures_ip_a = [
        _make_event(line_number=i, offset_seconds=i * 5, source_ip="198.51.100.10", username="app_user")
        for i in range(1, 6)
    ]
    # Different source IP logs in as same username -> 0 sequence alerts
    success_ip_b = _make_event(
        line_number=6, offset_seconds=35, source_ip="198.51.100.20", username="app_user", result=AUTH_SUCCESS
    )
    assert detect_success_after_failures([*five_failures_ip_a, success_ip_b]) == []

    # Same source IP logs in as different username -> 0 sequence alerts
    success_other_user = _make_event(
        line_number=7, offset_seconds=35, source_ip="198.51.100.10", username="backup_svc", result=AUTH_SUCCESS
    )
    assert detect_success_after_failures([*five_failures_ip_a, success_other_user]) == []


# ---------------------------------------------------------------------------
# Window Boundaries, Configurable Settings, Ordering & Duplicate Prevention
# ---------------------------------------------------------------------------


def test_rolling_window_boundary_300s_inclusive_vs_301s_expired() -> None:
    """Success at exactly 300s from the 1st of 5 failures qualifies; at 301s the 1st failure expires."""
    failures = [
        _make_event(1, 0),
        _make_event(2, 60),
        _make_event(3, 120),
        _make_event(4, 180),
        _make_event(5, 240),
    ]
    success_at_300 = _make_event(6, 300, result=AUTH_SUCCESS)
    alerts_300 = detect_success_after_failures([*failures, success_at_300], DetectionConfig(5, 5, 2026))
    assert len(alerts_300) == 1
    assert alerts_300[0].failure_count == 5

    success_at_301 = _make_event(6, 301, result=AUTH_SUCCESS)
    assert detect_success_after_failures([*failures, success_at_301], DetectionConfig(5, 5, 2026)) == []


def test_configurable_detection_settings() -> None:
    """Verify threshold and window_minutes settings dynamically control sequence detection."""
    three_fails_slow = [
        _make_event(1, 0, result=AUTH_FAILURE),
        _make_event(2, 240, result=AUTH_FAILURE),
        _make_event(3, 480, result=AUTH_FAILURE),
        _make_event(4, 510, result=AUTH_SUCCESS),
    ]
    # Default 5 / 5m -> 0 alerts; 3 / 5m -> 0 alerts (480s > 300s); 3 / 10m -> 1 alert!
    assert detect_success_after_failures(three_fails_slow, DetectionConfig(5, 5, 2026)) == []
    assert detect_success_after_failures(three_fails_slow, DetectionConfig(3, 5, 2026)) == []

    wide_alerts = detect_success_after_failures(three_fails_slow, DetectionConfig(3, 10, 2026))
    assert len(wide_alerts) == 1
    assert wide_alerts[0].failure_count == 3


def test_duplicate_alert_prevention_and_streak_reset_on_success() -> None:
    """Subsequent routine logins must not re-trigger on an already-consumed failure burst."""
    failures = [_make_event(line_number=i, offset_seconds=i * 5, result=AUTH_FAILURE) for i in range(1, 6)]
    first_success = _make_event(line_number=6, offset_seconds=35, result=AUTH_SUCCESS)
    second_routine_success = _make_event(line_number=7, offset_seconds=60, result=AUTH_SUCCESS)

    alerts = detect_success_after_failures([*failures, first_success, second_routine_success])
    assert len(alerts) == 1
    assert alerts[0].last_seen == first_success.timestamp
    assert [ev.line_number for ev in alerts[0].evidence_events] == [1, 2, 3, 4, 5, 6]

    # Verify two below-threshold typo logins separated by a valid session do not falsely accumulate (2 + 3).
    benign_two_sessions = [
        _make_event(1, 0, result=AUTH_FAILURE),
        _make_event(2, 5, result=AUTH_FAILURE),
        _make_event(3, 10, result=AUTH_SUCCESS),
        _make_event(4, 60, result=AUTH_FAILURE),
        _make_event(5, 65, result=AUTH_FAILURE),
        _make_event(6, 70, result=AUTH_FAILURE),
        _make_event(7, 75, result=AUTH_SUCCESS),
    ]
    assert detect_success_after_failures(benign_two_sessions, DetectionConfig(5, 5, 2026)) == []


def test_same_second_line_number_ordering_and_unordered_immutability() -> None:
    """Verify same-second line_number tie-breaking, determinism on shuffled input, and immutability."""
    # Success on Line 1 BEFORE 5 failures on Lines 2..6 in the exact same second -> 0 sequence alerts.
    success_first = [
        _make_event(1, 0, result=AUTH_SUCCESS),
        *[_make_event(i, 0, result=AUTH_FAILURE) for i in range(2, 7)],
    ]
    assert detect_success_after_failures(success_first) == []

    # 5 failures on Lines 1..5 BEFORE success on Line 6 in the exact same second -> 1 sequence alert.
    failures_first = [
        *[_make_event(i, 0, result=AUTH_FAILURE) for i in range(1, 6)],
        _make_event(6, 0, result=AUTH_SUCCESS),
    ]
    shuffled = list(failures_first)
    random.Random(42).shuffle(shuffled)
    before_copy = list(shuffled)
    before_ids = [id(ev) for ev in shuffled]

    expected = detect_success_after_failures(failures_first)
    actual = detect_success_after_failures(shuffled)

    assert shuffled == before_copy
    assert [id(ev) for ev in shuffled] == before_ids
    assert actual == expected
    assert len(actual) == 1


def test_empty_input_invalid_config_and_alert_collision_guard() -> None:
    """Verify empty inputs, invalid config rejection, and combine_alerts collision detection."""
    assert detect_success_after_failures([]) == []
    assert group_events_by_actor([]) == {}
    assert combine_alerts([], []) == []

    with pytest.raises(TypeError, match="DetectionConfig"):
        detect_success_after_failures([], config=123)  # type: ignore[arg-type]

    sample_events = [
        *[_make_event(i, i * 5, result=AUTH_FAILURE) for i in range(1, 6)],
        _make_event(6, 40, result=AUTH_SUCCESS),
    ]
    seq_alerts = detect_success_after_failures(sample_events)
    with pytest.raises(ValueError, match="Duplicate alert_id"):
        combine_alerts(seq_alerts, seq_alerts)


# ---------------------------------------------------------------------------
# Stage 1 Provisional Synthetic Dataset Acceptance & Coexistence Tests (# 7)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "filename",
        "expected_threshold_count",
        "expected_sequence_count",
        "expected_total_count",
        "expected_sequence_lines",
    ),
    [
        ("ssh_benign_only.log", 0, 0, 0, []),
        ("ssh_bruteforce_seq.log", 2, 1, 3, [[12, 13, 14, 15, 16, 17]]),
        ("ssh_malformed_edge.log", 0, 0, 0, []),
        ("ssh_mixed_realistic.log", 2, 1, 3, [[28, 29, 30, 31, 32, 34]]),
    ],
)
def test_both_detectors_match_ground_truth_and_coexist_cleanly(
    filename: str,
    expected_threshold_count: int,
    expected_sequence_count: int,
    expected_total_count: int,
    expected_sequence_lines: list[list[int]],
) -> None:
    """Validate threshold + sequence detectors and raw evidence across all 4 synthetic fixtures."""
    dataset_path = SYNTHETIC_DATA_DIR / filename
    raw_file_lines = dataset_path.read_text(encoding="utf-8").splitlines()
    config = create_detection_config(failure_threshold=5, window_minutes=5, reference_year=2026)

    parsed = parse_log_file(dataset_path, reference_year=config.reference_year)
    threshold_alerts = detect_threshold_breaches(parsed.events, config)
    sequence_alerts = detect_success_after_failures(parsed.events, config)
    combined = combine_alerts(threshold_alerts, sequence_alerts)

    assert len(threshold_alerts) == expected_threshold_count
    assert len(sequence_alerts) == expected_sequence_count
    assert len(combined) == expected_total_count

    assert all(a.rule_id == THRESHOLD_RULE_ID and a.severity == THRESHOLD_ALERT_SEVERITY for a in threshold_alerts)
    assert all(a.rule_id == SEQUENCE_RULE_ID and a.severity == SEQUENCE_ALERT_SEVERITY for a in sequence_alerts)

    assert [[ev.line_number for ev in a.evidence_events] for a in sequence_alerts] == expected_sequence_lines

    for seq_alert in sequence_alerts:
        assert seq_alert.failure_count == len(seq_alert.evidence_events) - 1
        assert all(ev.result == AUTH_FAILURE for ev in seq_alert.evidence_events[:-1])
        assert seq_alert.evidence_events[-1].result == AUTH_SUCCESS
        for ev in seq_alert.evidence_events:
            assert ev.raw_line == raw_file_lines[ev.line_number - 1]
