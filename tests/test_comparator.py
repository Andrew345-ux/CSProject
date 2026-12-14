"""Automated unit, metric-evaluation, and dataset-acceptance tests for `src.comparator` (Stage 5).

Validates the selected innovation component (Threshold Sensitivity Analysis, TC-09):
    - Multi-configuration comparison across Strict, Baseline, Relaxed, and Wide profiles
    - Separate threshold, sequence, total alert, and consolidated unique-incident counts
    - Exact consistency with direct `src.threshold_detector` and `src.sequence_detector` runs
    - Empty dataset and invalid configuration / ground-truth error handling
    - Determinism on unordered inputs, input immutability, and original evidence preservation
    - Incident-level TP, FP, FN, Precision, Recall, and F1 Score calculation on independently
      labelled fictional evaluation scenarios
    - Explicit zero-denominator handling (`TP+FP=0`, `TP+FN=0`, `Precision+Recall=0` -> None / 'N/A')
    - Honest `N/A` metric reporting when configuration-independent ground truth is unavailable
"""

from dataclasses import replace
from datetime import datetime, timedelta
import random

import pytest

from src.comparator import (
    NA_LABEL,
    GroundTruthIncident,
    SensitivityProfile,
    build_default_profiles,
    compare_configurations,
    consolidate_alerts_into_incidents,
    evaluate_against_ground_truth,
)
from src.config import SYNTHETIC_DATA_DIR, create_detection_config
from src.models import AUTH_FAILURE, AUTH_SUCCESS, AuthResult, DetectionConfig, ParsedSSHEvent
from src.parser import parse_log_file
from src.sequence_detector import combine_alerts, detect_success_after_failures
from src.threshold_detector import detect_threshold_breaches


def _make_event(
    line_number: int,
    offset_seconds: int,
    source_ip: str,
    username: str,
    result: AuthResult = AUTH_FAILURE,
) -> ParsedSSHEvent:
    """Build a deterministic fictional offline `ParsedSSHEvent` for evaluation tests."""
    base_time = datetime(2026, 11, 16, 9, 0, 0)
    ts = base_time + timedelta(seconds=offset_seconds)
    action = "Failed password" if result == AUTH_FAILURE else "Accepted password"
    raw_line = (
        f"{ts.strftime('%b %d %H:%M:%S')} lab-ssh-01 sshd[{30000 + line_number}]: "
        f"{action} for {username} from {source_ip} port {52000 + line_number} ssh2"
    )
    return ParsedSSHEvent(
        line_number=line_number,
        raw_line=raw_line,
        timestamp=ts,
        source_ip=source_ip,
        username=username,
        result=result,
        is_invalid_user=False,
    )


# ---------------------------------------------------------------------------
# Stage 1 Synthetic Dataset Sensitivity Comparison Acceptance Tests (TC-09)
# ---------------------------------------------------------------------------


def test_bruteforce_seq_dataset_sensitivity_progression_tc09() -> None:
    """TC-09: Verify 7 -> 3 -> 0 total alerts (6 -> 2 -> 0 unique incidents) on ssh_bruteforce_seq.log."""
    dataset_path = SYNTHETIC_DATA_DIR / "ssh_bruteforce_seq.log"
    raw_lines = dataset_path.read_text(encoding="utf-8").splitlines()
    parsed = parse_log_file(dataset_path, reference_year=2026)

    report = compare_configurations(parsed.events, build_default_profiles(2026), ground_truth=None)

    assert report.total_input_events == 30
    assert [r.profile_name for r in report.profile_results] == ["Strict", "Baseline", "Relaxed"]
    assert [r.threshold_alert_count for r in report.profile_results] == [6, 2, 0]
    assert [r.sequence_alert_count for r in report.profile_results] == [1, 1, 0]
    assert [r.total_alert_count for r in report.profile_results] == [7, 3, 0]
    # Block C emits both BF-0002 (lines 12..16) and SEQ-0001 (lines 12..17) -> 1 unique incident!
    assert [r.unique_incident_count for r in report.profile_results] == [6, 2, 0]

    # Verify missing ground truth reports N/A rather than fabricated scores, and preserves raw evidence.
    for res in report.profile_results:
        assert res.metrics.evaluation_available is False
        assert res.metrics.precision is None
        assert res.metrics.recall is None
        assert res.metrics.f1_score is None
        for alert in res.combined_alerts:
            for ev in alert.evidence_events:
                assert ev.raw_line == raw_lines[ev.line_number - 1]


def test_mixed_realistic_dataset_four_profile_comparison_and_consistency_tc09() -> None:
    """TC-09: Verify Strict, Baseline, Relaxed, and Wide Window profiles match ground truth & detectors."""
    parsed = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_mixed_realistic.log", reference_year=2026)
    profiles = [
        SensitivityProfile("Strict", create_detection_config(3, 5, 2026)),
        SensitivityProfile("Baseline", create_detection_config(5, 5, 2026)),
        SensitivityProfile("Relaxed", create_detection_config(8, 5, 2026)),
        SensitivityProfile("Wide Window", create_detection_config(3, 10, 2026)),
    ]

    report = compare_configurations(parsed.events, profiles=profiles, ground_truth=None)

    assert [r.threshold_alert_count for r in report.profile_results] == [3, 2, 0, 4]
    assert [r.sequence_alert_count for r in report.profile_results] == [1, 1, 0, 1]
    assert [r.total_alert_count for r in report.profile_results] == [4, 3, 0, 5]
    assert [r.unique_incident_count for r in report.profile_results] == [3, 2, 0, 4]

    # Verify 100% consistency with calling Stage 3 and Stage 4 detection engines directly.
    for res in report.profile_results:
        direct_bf = detect_threshold_breaches(parsed.events, res.config)
        direct_seq = detect_success_after_failures(parsed.events, res.config)
        direct_comb = combine_alerts(direct_bf, direct_seq)
        assert list(res.threshold_alerts) == direct_bf
        assert list(res.sequence_alerts) == direct_seq
        assert list(res.combined_alerts) == direct_comb

    rows = report.to_summary_rows()
    assert len(rows) == 4
    assert rows[1]["profile_name"] == "Baseline"
    assert rows[1]["total_alerts"] == 3
    assert rows[1]["unique_incidents"] == 2
    assert rows[1]["precision"] == NA_LABEL
    assert rows[1]["f1_score"] == NA_LABEL


# ---------------------------------------------------------------------------
# Ground-Truth Matching, Precision/Recall/F1, and Zero-Denominator Tests
# ---------------------------------------------------------------------------


def test_metrics_on_independently_labelled_fictional_evaluation_case() -> None:
    """Verify TP, FP, FN, Precision, Recall, and F1 on an independently annotated synthetic case.

    Independent Ground Truth (3 True Attack Incidents + 2 Benign User Typo Clusters):
        - GT-1 (lines 1..7): 7-failure brute-force burst from 198.51.100.11 on 'legacy_admin'
        - GT-2 (lines 10..15): 5-failure + 1-success compromise sequence from 203.0.113.22 on 'app_user'
        - GT-3 (lines 20..23): 4-failure low-volume probe from 198.51.100.33 on 'deploy_bot'
        - Benign-A (lines 30..32): 3-failure benign user password typo from 192.0.2.44 on 'lab_operator'
        - Benign-B (line 40): 1-failure benign user typo from 192.0.2.55 on 'backup_svc'
    """
    events = [
        # GT-1: 7 failures (lines 1..7)
        *[_make_event(i, i * 5, "198.51.100.11", "legacy_admin", AUTH_FAILURE) for i in range(1, 8)],
        # GT-2: 5 failures + 1 success (lines 10..15)
        *[_make_event(10 + i, 600 + i * 5, "203.0.113.22", "app_user", AUTH_FAILURE) for i in range(5)],
        _make_event(15, 635, "203.0.113.22", "app_user", AUTH_SUCCESS),
        # GT-3: 4 failures (lines 20..23)
        *[_make_event(20 + i, 1200 + i * 10, "198.51.100.33", "deploy_bot", AUTH_FAILURE) for i in range(4)],
        # Benign-A: 3 failures (lines 30..32)
        *[_make_event(30 + i, 1800 + i * 10, "192.0.2.44", "lab_operator", AUTH_FAILURE) for i in range(3)],
        # Benign-B: 1 failure (line 40)
        _make_event(40, 2400, "192.0.2.55", "backup_svc", AUTH_FAILURE),
    ]

    ground_truth = [
        GroundTruthIncident("GT-1", "198.51.100.11", "legacy_admin", frozenset(range(1, 8))),
        GroundTruthIncident("GT-2", "203.0.113.22", "app_user", frozenset(range(10, 16))),
        GroundTruthIncident("GT-3", "198.51.100.33", "deploy_bot", frozenset(range(20, 24))),
    ]

    report = compare_configurations(events, build_default_profiles(2026), ground_truth=ground_truth)
    strict, baseline, relaxed = report.profile_results

    # 1. Strict (3 / 5m): 5 total alerts (4 unique incidents: GT-1, GT-2 [BF+SEQ merged], GT-3, Benign-A)
    assert strict.total_alert_count == 5
    assert strict.unique_incident_count == 4
    assert strict.metrics.evaluation_available is True
    assert (strict.metrics.true_positives, strict.metrics.false_positives, strict.metrics.false_negatives) == (3, 1, 0)
    assert strict.metrics.precision == pytest.approx(0.75)
    assert strict.metrics.recall == pytest.approx(1.0)
    assert strict.metrics.f1_score == pytest.approx(6.0 / 7.0)

    # 2. Baseline (5 / 5m): 3 total alerts (2 unique incidents: GT-1, GT-2; misses GT-3; 0 FP)
    assert baseline.total_alert_count == 3
    assert baseline.unique_incident_count == 2
    assert (
        baseline.metrics.true_positives,
        baseline.metrics.false_positives,
        baseline.metrics.false_negatives,
    ) == (2, 0, 1)
    assert baseline.metrics.precision == pytest.approx(1.0)
    assert baseline.metrics.recall == pytest.approx(2.0 / 3.0)
    assert baseline.metrics.f1_score == pytest.approx(0.8)

    # 3. Relaxed (8 / 5m): 0 detected incidents -> TP=0, FP=0, FN=3 -> Precision & F1 zero-denominator None!
    assert relaxed.total_alert_count == 0
    assert (
        relaxed.metrics.true_positives,
        relaxed.metrics.false_positives,
        relaxed.metrics.false_negatives,
    ) == (0, 0, 3)
    assert relaxed.metrics.precision is None
    assert relaxed.metrics.recall == pytest.approx(0.0)
    assert relaxed.metrics.f1_score is None
    assert relaxed.metrics.to_display_dict()["precision"] == NA_LABEL
    assert relaxed.metrics.to_display_dict()["f1_score"] == NA_LABEL


def test_benign_dataset_false_positive_and_zero_denominator_handling() -> None:
    """Verify verified-benign datasets (ground_truth=[]) handle 0/0 and higher-alert FP regressions."""
    benign_parsed = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_benign_only.log", reference_year=2026)
    malformed_parsed = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_malformed_edge.log", reference_year=2026)

    profiles = [
        SensitivityProfile("Over-Aggressive", create_detection_config(1, 5, 2026)),
        SensitivityProfile("Strict", create_detection_config(3, 5, 2026)),
        SensitivityProfile("Baseline", create_detection_config(5, 5, 2026)),
    ]

    benign_report = compare_configurations(benign_parsed.events, profiles=profiles, ground_truth=[])
    over_agg, strict, baseline = benign_report.profile_results

    # Over-Aggressive (T=1) flags 3 benign user-typo actors -> 3 False Positives, Precision = 0.0!
    assert over_agg.unique_incident_count == 3
    assert (over_agg.metrics.true_positives, over_agg.metrics.false_positives, over_agg.metrics.false_negatives) == (0, 3, 0)
    assert over_agg.metrics.precision == pytest.approx(0.0)
    assert over_agg.metrics.recall is None
    assert over_agg.metrics.f1_score is None

    # Strict & Baseline produce 0 alerts on benign logs -> TP=0, FP=0, FN=0 (all ratios N/A)
    for clean_res in (strict, baseline):
        assert clean_res.total_alert_count == 0
        assert (clean_res.metrics.true_positives, clean_res.metrics.false_positives, clean_res.metrics.false_negatives) == (0, 0, 0)
        assert clean_res.metrics.precision is None
        assert clean_res.metrics.recall is None
        assert clean_res.metrics.f1_score is None

    malformed_report = compare_configurations(malformed_parsed.events)
    assert all(not r.metrics.evaluation_available for r in malformed_report.profile_results)
    assert [r.total_alert_count for r in malformed_report.profile_results] == [0, 0, 0]


def test_zero_precision_and_zero_recall_f1_zero_denominator() -> None:
    """When TP=0, FP>0, and FN>0, Precision=0.0 and Recall=0.0, so F1 denominator (P+R=0) yields None."""
    events = [_make_event(i, i * 5, "192.0.2.44", "benign_user", AUTH_FAILURE) for i in range(1, 4)]
    gt = [GroundTruthIncident("GT-MISS", "198.51.100.99", "target_user", frozenset({50, 51, 52}))]

    report = compare_configurations(events, [DetectionConfig(3, 5, 2026)], ground_truth=gt)
    metrics = report.profile_results[0].metrics

    assert (metrics.true_positives, metrics.false_positives, metrics.false_negatives) == (0, 1, 1)
    assert metrics.precision == pytest.approx(0.0)
    assert metrics.recall == pytest.approx(0.0)
    assert metrics.f1_score is None


# ---------------------------------------------------------------------------
# Empty Input, Invalid Configurations, Determinism & Immutability Tests
# ---------------------------------------------------------------------------


def test_empty_dataset_handling() -> None:
    """Empty event sequences return 0 alerts across all profiles without error."""
    report = compare_configurations([])
    assert report.total_input_events == 0
    assert len(report.profile_results) == 3
    assert all(r.total_alert_count == 0 and r.unique_incident_count == 0 for r in report.profile_results)
    assert consolidate_alerts_into_incidents([]) == []


def test_invalid_profiles_and_ground_truth_validation() -> None:
    """Invalid profile lists, duplicate names, and malformed GroundTruthIncident objects raise errors."""
    with pytest.raises(ValueError, match="cannot be empty"):
        compare_configurations([], profiles=[])

    with pytest.raises(TypeError, match="profiles"):
        compare_configurations([], profiles="Strict")  # type: ignore[arg-type]

    with pytest.raises(TypeError, match="Invalid profile entry"):
        compare_configurations([], profiles=["not_a_config"])  # type: ignore[list-item]

    cfg = create_detection_config(5, 5, 2026)
    with pytest.raises(ValueError, match="Duplicate sensitivity profile name"):
        compare_configurations([], profiles=[SensitivityProfile("Dup", cfg), SensitivityProfile("Dup", cfg)])

    with pytest.raises(ValueError, match="non-empty string"):
        SensitivityProfile("   ", cfg)

    with pytest.raises(TypeError, match="DetectionConfig"):
        SensitivityProfile("Bad", "not_a_config")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="evidence_line_numbers"):
        GroundTruthIncident("GT-1", "192.0.2.1", "user", frozenset())

    gt = GroundTruthIncident("GT-1", "192.0.2.1", "user", frozenset({1, 2}))
    with pytest.raises(ValueError, match="Duplicate GroundTruthIncident"):
        evaluate_against_ground_truth([], [gt, gt])

    with pytest.raises(TypeError, match="ground_truth"):
        evaluate_against_ground_truth([], "invalid")  # type: ignore[arg-type]


def test_determinism_and_input_immutability() -> None:
    """Shuffled event inputs produce identical comparison reports without mutating inputs."""
    parsed = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_mixed_realistic.log", reference_year=2026)
    ordered_events = list(parsed.events)

    shuffled_events = list(ordered_events)
    random.Random(202612).shuffle(shuffled_events)
    events_snapshot = list(shuffled_events)
    event_ids = [id(ev) for ev in shuffled_events]

    configs = [DetectionConfig(3, 5, 2026), DetectionConfig(5, 5, 2026)]
    configs_snapshot = list(configs)

    report_ordered = compare_configurations(ordered_events, profiles=configs)
    report_shuffled = compare_configurations(shuffled_events, profiles=configs)

    assert shuffled_events == events_snapshot
    assert [id(ev) for ev in shuffled_events] == event_ids
    assert configs == configs_snapshot
    assert report_shuffled == report_ordered


def test_bridge_alert_joins_both_incident_groups() -> None:
    """An alert with evidence in two earlier groups connects all three."""
    events = [_make_event(i, i, "192.0.2.1", "user") for i in range(1, 5)]
    template = detect_threshold_breaches(events, DetectionConfig(2, 5))[0]
    groups = [(0, 2), (1, 3), (2, 3)]
    alerts = [
        replace(template, alert_id=f"BF-{i}", first_seen=events[start].timestamp,
                last_seen=events[end].timestamp, evidence_events=[events[start], events[end]])
        for i, (start, end) in enumerate(groups, 1)
    ]
    incidents = consolidate_alerts_into_incidents(alerts)
    assert len(incidents) == 1
    assert incidents[0].alert_ids == ("BF-1", "BF-2", "BF-3")
    assert incidents[0].evidence_line_numbers == (1, 2, 3, 4)


def test_one_to_one_scores_are_independent_of_label_order() -> None:
    """Two detected bursts can each match a distinct label despite a shared candidate."""
    events = [_make_event(i, seconds, "192.0.2.1", "user")
              for i, seconds in enumerate([0, 1, 900, 901], 1)]
    labels = [
        GroundTruthIncident("A", "192.0.2.1", "user", frozenset({1, 3})),
        GroundTruthIncident("B", "192.0.2.1", "user", frozenset({2})),
    ]
    for ordered_labels in (labels, labels[::-1]):
        result = compare_configurations(events, [DetectionConfig(2, 5)], ordered_labels)
        metrics = result.profile_results[0].metrics
        assert (metrics.true_positives, metrics.false_positives, metrics.false_negatives) == (2, 0, 0)
