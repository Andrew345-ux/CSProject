"""Threshold Sensitivity Analysis evaluation engine for SSH Sentinel (Stage 5).

Compares the behavior of the existing mandatory detection engines
(`src.threshold_detector` and `src.sequence_detector`) across multiple
`(failure_threshold, window_minutes)` configurations on identical offline
parsed SSH authentication datasets.

Methodological principles:
    - Evaluation component only: introduces zero new detection rules and reuses
      the Stage 3 and Stage 4 detectors directly without duplicating logic.
    - Alerts vs. Unique Incidents: distinguishes raw alert volume from unique
      security incidents by consolidating overlapping threshold (`RULE-BF-01`)
      and sequence (`RULE-SEQ-02`) alerts that share `(source_ip, username)` and
      supporting log line numbers.
    - Non-circular Ground-Truth Evaluation: computes TP, FP, FN, Precision,
      Recall, and F1 Score at the unique-incident level ONLY when independent
      ground-truth incident labels are provided. Never infers ground truth from
      a detector's own output, marks unavailable or zero-denominator metrics
      explicitly as `None` (`"N/A"` in display rows), and never assumes higher
      alert volume implies better security performance.
    - Scoped defensive interpretation: explains sensitivity, false-alarm risk,
      missed-detection risk, and analyst workload without claiming any single
      configuration is universally optimal.

This module uses Python standard-library modules only and remains completely
independent of Streamlit and Plotly.
"""

from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime

from src.config import (
    DEFAULT_REFERENCE_YEAR,
    DEFAULT_SENSITIVITY_PROFILES,
    create_detection_config,
    validate_positive_int,
    validate_reference_year,
)
from src.models import Alert, DetectionConfig, ParsedSSHEvent
from src.sequence_detector import SEQUENCE_ALERT_SEVERITY, combine_alerts, detect_success_after_failures
from src.threshold_detector import THRESHOLD_ALERT_SEVERITY, detect_threshold_breaches

NA_LABEL: str = "N/A"


@dataclass(frozen=True)
class SensitivityProfile:
    """Named detection configuration evaluated during sensitivity analysis."""

    name: str
    config: DetectionConfig

    def __post_init__(self) -> None:
        """Validate profile name and configuration type."""
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("SensitivityProfile.name must be a non-empty string.")
        if not isinstance(self.config, DetectionConfig):
            raise TypeError(
                f"SensitivityProfile.config must be a DetectionConfig, got {type(self.config).__name__}."
            )


@dataclass(frozen=True)
class DetectedIncident:
    """Unique detected security incident consolidating overlapping rule alerts.

    When a failure burst (`RULE-BF-01`) is immediately followed by a successful
    login (`RULE-SEQ-02`) for the same `(source_ip, username)`, both alerts share
    the underlying failed log lines and represent one unique security incident
    generating two alerts.
    """

    incident_index: int
    source_ip: str
    username: str
    first_seen: datetime
    last_seen: datetime
    highest_severity: str
    rule_ids: tuple[str, ...]
    alert_ids: tuple[str, ...]
    evidence_line_numbers: tuple[int, ...]


@dataclass(frozen=True)
class GroundTruthIncident:
    """Independently annotated true-positive security incident for evaluation."""

    incident_id: str
    source_ip: str
    username: str
    evidence_line_numbers: frozenset[int]
    description: str = ""

    def __post_init__(self) -> None:
        """Validate ground-truth label integrity."""
        if not isinstance(self.incident_id, str) or not self.incident_id.strip():
            raise ValueError("GroundTruthIncident.incident_id must be a non-empty string.")
        if not isinstance(self.source_ip, str) or not self.source_ip.strip():
            raise ValueError("GroundTruthIncident.source_ip must be a non-empty string.")
        if not isinstance(self.username, str) or not self.username.strip():
            raise ValueError("GroundTruthIncident.username must be a non-empty string.")
        if not isinstance(self.evidence_line_numbers, frozenset) or not self.evidence_line_numbers:
            raise ValueError(
                "GroundTruthIncident.evidence_line_numbers must be a non-empty frozenset of positive ints."
            )
        for line_no in self.evidence_line_numbers:
            validate_positive_int(line_no, "evidence_line_number")


@dataclass(frozen=True)
class IncidentEvaluationMetrics:
    """Incident-level classification metrics against independent ground truth.

    Fields are `None` (rendered as `"N/A"`) when independent ground truth is
    unavailable or when a ratio's denominator is zero (`TP + FP == 0`,
    `TP + FN == 0`, or `Precision + Recall == 0`).
    """

    evaluation_available: bool
    ground_truth_count: int | None
    true_positives: int | None
    false_positives: int | None
    false_negatives: int | None
    precision: float | None
    recall: float | None
    f1_score: float | None
    note: str

    def to_display_dict(self) -> dict[str, int | str]:
        """Format metric values for dashboard tables, rendering `None` as `'N/A'`."""
        return {
            "ground_truth_incidents": (
                self.ground_truth_count if self.ground_truth_count is not None else NA_LABEL
            ),
            "tp": self.true_positives if self.true_positives is not None else NA_LABEL,
            "fp": self.false_positives if self.false_positives is not None else NA_LABEL,
            "fn": self.false_negatives if self.false_negatives is not None else NA_LABEL,
            "precision": f"{self.precision:.4f}" if self.precision is not None else NA_LABEL,
            "recall": f"{self.recall:.4f}" if self.recall is not None else NA_LABEL,
            "f1_score": f"{self.f1_score:.4f}" if self.f1_score is not None else NA_LABEL,
        }


@dataclass(frozen=True)
class ProfileComparisonResult:
    """Complete detection and evaluation outcome for one configuration profile."""

    profile_name: str
    config: DetectionConfig
    threshold_alerts: tuple[Alert, ...]
    sequence_alerts: tuple[Alert, ...]
    combined_alerts: tuple[Alert, ...]
    detected_incidents: tuple[DetectedIncident, ...]
    threshold_alert_count: int
    sequence_alert_count: int
    total_alert_count: int
    unique_incident_count: int
    unique_actor_count: int
    supporting_line_numbers: tuple[int, ...]
    metrics: IncidentEvaluationMetrics
    interpretation: str


@dataclass(frozen=True)
class SensitivityComparisonReport:
    """Aggregated multi-configuration sensitivity analysis output for a dataset."""

    total_input_events: int
    profile_results: tuple[ProfileComparisonResult, ...]
    summary_interpretation: str

    def to_summary_rows(self) -> list[dict[str, object]]:
        """Return flat dictionaries suitable for tabular/chart display in Stage 6."""
        rows: list[dict[str, object]] = []
        for res in self.profile_results:
            metric_display = res.metrics.to_display_dict()
            rows.append(
                {
                    "profile_name": res.profile_name,
                    "failure_threshold": res.config.failure_threshold,
                    "window_minutes": res.config.window_minutes,
                    "threshold_alerts": res.threshold_alert_count,
                    "sequence_alerts": res.sequence_alert_count,
                    "total_alerts": res.total_alert_count,
                    "unique_incidents": res.unique_incident_count,
                    "unique_actors": res.unique_actor_count,
                    "supporting_lines_count": len(res.supporting_line_numbers),
                    **metric_display,
                    "evaluation_note": res.metrics.note,
                }
            )
        return rows


def build_default_profiles(
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> list[SensitivityProfile]:
    """Build the default (`Strict`, `Baseline`, `Relaxed`) sensitivity profiles."""
    validated_year = validate_reference_year(reference_year)
    return [
        SensitivityProfile(
            name=label,
            config=create_detection_config(
                failure_threshold=threshold,
                window_minutes=window_minutes,
                reference_year=validated_year,
            ),
        )
        for label, threshold, window_minutes in DEFAULT_SENSITIVITY_PROFILES
    ]


def _normalize_profiles(
    profiles: Sequence[SensitivityProfile | DetectionConfig] | None,
) -> list[SensitivityProfile]:
    """Validate and convert profile inputs into distinct `SensitivityProfile` objects."""
    if profiles is None:
        return build_default_profiles()
    if isinstance(profiles, (str, bytes)) or not isinstance(profiles, Sequence):
        raise TypeError("profiles must be a sequence of SensitivityProfile or DetectionConfig objects.")
    if len(profiles) == 0:
        raise ValueError("profiles cannot be empty; provide at least one configuration.")

    normalized: list[SensitivityProfile] = []
    seen_names: set[str] = set()

    for index, item in enumerate(profiles, start=1):
        if isinstance(item, SensitivityProfile):
            profile = item
        elif isinstance(item, DetectionConfig):
            auto_name = f"Profile {index} (T={item.failure_threshold}, W={item.window_minutes}m)"
            profile = SensitivityProfile(name=auto_name, config=item)
        else:
            raise TypeError(
                f"Invalid profile entry at index {index - 1}: expected SensitivityProfile or "
                f"DetectionConfig, got {type(item).__name__}."
            )

        clean_name = profile.name.strip()
        if clean_name in seen_names:
            raise ValueError(f"Duplicate sensitivity profile name '{clean_name}'.")
        seen_names.add(clean_name)
        normalized.append(SensitivityProfile(name=clean_name, config=profile.config))

    return normalized


def consolidate_alerts_into_incidents(alerts: Sequence[Alert]) -> list[DetectedIncident]:
    """Group overlapping alerts for the same `(source_ip, username)` into unique incidents.

    Two alerts belong to the same unique security incident when they share the
    same `(source_ip, username)` AND share at least one supporting log line
    number in `evidence_events` (for example, `BF-0002` on lines 12..16 and
    `SEQ-0001` on lines 12..17).

    Args:
        alerts: Combined threshold and sequence `Alert` objects for one configuration.

    Returns:
        Deterministically ordered list of `DetectedIncident` objects.
    """
    if not alerts:
        return []

    sorted_alerts = sorted(
        alerts,
        key=lambda a: (a.first_seen, a.last_seen, a.source_ip, a.username, a.alert_id),
    )

    # Each group contains every alert connected by shared evidence for one actor.
    groups_by_actor: dict[tuple[str, str], list[tuple[set[int], list[Alert]]]] = {}
    for alert in sorted_alerts:
        actor = (alert.source_ip, alert.username)
        lines = {event.line_number for event in alert.evidence_events}
        members = [alert]
        separate_groups = []
        for prior_lines, prior_members in groups_by_actor.get(actor, []):
            if lines.isdisjoint(prior_lines):
                separate_groups.append((prior_lines, prior_members))
            else:
                lines.update(prior_lines)
                members.extend(prior_members)
        separate_groups.append((lines, members))
        groups_by_actor[actor] = separate_groups

    incidents: list[DetectedIncident] = []
    for (source_ip, username), groups in groups_by_actor.items():
        for lines, members in groups:
            members.sort(key=lambda a: (a.first_seen, a.last_seen, a.alert_id))
            severity = THRESHOLD_ALERT_SEVERITY
            if any(a.severity == SEQUENCE_ALERT_SEVERITY for a in members):
                severity = SEQUENCE_ALERT_SEVERITY
            incidents.append(DetectedIncident(
                incident_index=0,
                source_ip=source_ip,
                username=username,
                first_seen=members[0].first_seen,
                last_seen=max(a.last_seen for a in members),
                highest_severity=severity,
                rule_ids=tuple(dict.fromkeys(a.rule_id for a in members)),
                alert_ids=tuple(a.alert_id for a in members),
                evidence_line_numbers=tuple(sorted(lines)),
            ))

    incidents.sort(key=lambda i: (i.first_seen, i.last_seen, i.source_ip, i.username,
                                  i.evidence_line_numbers))
    return [replace(incident, incident_index=index) for index, incident in enumerate(incidents, 1)]


def _count_one_to_one_matches(candidates: list[list[int]]) -> int:
    """Find the largest set of distinct detection-to-label pairs."""
    owner: dict[int, int] = {}
    assigned_label: dict[int, int] = {}
    for start in range(len(candidates)):
        queue = deque([start])
        reached_from: dict[int, int] = {}
        while queue:
            detection = queue.popleft()
            for label in candidates[detection]:
                if label in reached_from:
                    continue
                reached_from[label] = detection
                if label in owner:
                    queue.append(owner[label])
                    continue
                # Trace back from the free label, moving earlier assignments
                # as needed to make room for the new detection.
                while True:
                    current = reached_from[label]
                    owner[label] = current
                    previous = assigned_label.get(current)
                    assigned_label[current] = label
                    if previous is None:
                        break
                    label = previous
                break
            if start in assigned_label:
                break
    return len(assigned_label)


def evaluate_against_ground_truth(
    detected_incidents: Sequence[DetectedIncident],
    ground_truth: Sequence[GroundTruthIncident] | None,
) -> IncidentEvaluationMetrics:
    """Evaluate unique detected incidents against independent ground-truth labels.

    Evaluation unit & 1-to-1 matching criteria:
        - Unit of evaluation: `DetectedIncident` versus `GroundTruthIncident`.
        - A detected incident matches a ground-truth incident when both share the
          exact `(source_ip, username)` AND have at least one overlapping
          1-based log line number (`evidence_line_numbers`).
        - Each ground-truth incident matches at most one detected incident (1-to-1),
          preventing duplicate alerts or split windows from inflating True Positives.
        - Zero denominators (`TP + FP == 0`, `TP + FN == 0`, or `Precision + Recall == 0`)
          yield `None` (`"N/A"`) rather than fabricated `0.0` or `1.0` ratios.

    Args:
        detected_incidents: Consolidated unique incidents from one configuration run.
        ground_truth: Optional sequence of independently labelled `GroundTruthIncident`
            records. Pass `None` when configuration-independent semantic attack labels
            are unavailable; pass `[]` only when a dataset is independently verified
            to contain zero true attack incidents (100% benign).

    Returns:
        `IncidentEvaluationMetrics` with exact counts/scores or `None` (`"N/A"`).
    """
    if ground_truth is None:
        return IncidentEvaluationMetrics(
            evaluation_available=False,
            ground_truth_count=None,
            true_positives=None,
            false_positives=None,
            false_negatives=None,
            precision=None,
            recall=None,
            f1_score=None,
            note=(
                "N/A — Configuration-independent malicious/benign incident labels are "
                "not available for this dataset."
            ),
        )

    if isinstance(ground_truth, (str, bytes)) or not isinstance(ground_truth, Sequence):
        raise TypeError("ground_truth must be a sequence of GroundTruthIncident objects or None.")

    seen_gt_ids: set[str] = set()
    for gt_item in ground_truth:
        if not isinstance(gt_item, GroundTruthIncident):
            raise TypeError(
                f"Expected GroundTruthIncident in ground_truth, got {type(gt_item).__name__}."
            )
        if gt_item.incident_id in seen_gt_ids:
            raise ValueError(f"Duplicate GroundTruthIncident.incident_id '{gt_item.incident_id}'.")
        seen_gt_ids.add(gt_item.incident_id)

    candidates = [
        [index for index, label in enumerate(ground_truth)
         if (incident.source_ip, incident.username) == (label.source_ip, label.username)
         and not label.evidence_line_numbers.isdisjoint(incident.evidence_line_numbers)]
        for incident in detected_incidents
    ]
    tp = _count_one_to_one_matches(candidates)
    fp = len(detected_incidents) - tp
    fn = len(ground_truth) - tp

    precision: float | None = tp / (tp + fp) if (tp + fp) > 0 else None
    recall: float | None = tp / (tp + fn) if (tp + fn) > 0 else None

    if precision is not None and recall is not None and (precision + recall) > 0.0:
        f1_score: float | None = (2.0 * precision * recall) / (precision + recall)
    else:
        f1_score = None

    if len(ground_truth) == 0:
        note = (
            f"Evaluated against verified benign dataset (0 ground-truth attack incidents): "
            f"{fp} false positive incident(s); Recall and F1 are N/A (TP + FN = 0)."
        )
    elif (tp + fp) == 0:
        note = (
            f"No incidents detected against {len(ground_truth)} ground-truth incident(s): "
            f"Precision and F1 are N/A (TP + FP = 0)."
        )
    else:
        note = (
            f"Evaluated at unique-incident level against {len(ground_truth)} independent "
            f"ground-truth incident(s): TP={tp}, FP={fp}, FN={fn}."
        )

    return IncidentEvaluationMetrics(
        evaluation_available=True,
        ground_truth_count=len(ground_truth),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        note=note,
    )


def _build_profile_interpretation(
    profile: SensitivityProfile,
    threshold_count: int,
    sequence_count: int,
    unique_incidents: int,
    metrics: IncidentEvaluationMetrics,
) -> str:
    """Create a defensive CyberOps interpretation for one evaluated configuration."""
    total_alerts = threshold_count + sequence_count
    cfg = profile.config
    base = (
        f"Profile '{profile.name}' (threshold={cfg.failure_threshold} failures, "
        f"window={cfg.window_minutes} min) generated {total_alerts} total alert(s) "
        f"({threshold_count} threshold, {sequence_count} sequence) across "
        f"{unique_incidents} unique security incident(s)."
    )

    if total_alerts == 0:
        workload = (
            " Produces zero analyst triage queue on this dataset, minimizing false-alarm "
            "fatigue at the risk of missing lower-volume or slower password-guessing bursts."
        )
    else:
        overlap_note = (
            f" ({total_alerts - unique_incidents} overlapping alert(s) share evidence "
            f"between threshold and sequence rules.)"
            if total_alerts > unique_incidents
            else ""
        )
        workload = (
            f"{overlap_note} Lower thresholds or wider time windows increase sensitivity "
            f"and analyst review workload, requiring triage to rule out benign user typos."
        )

    if metrics.evaluation_available:
        metric_summary = (
            f" Ground-truth evaluation: TP={metrics.true_positives}, "
            f"FP={metrics.false_positives}, FN={metrics.false_negatives}."
        )
    else:
        metric_summary = " Ground-truth classification metrics: N/A (unannotated for semantic TP/FP)."

    return base + workload + metric_summary


def build_comparison_interpretation(
    total_events: int,
    results: Sequence[ProfileComparisonResult],
) -> str:
    """Summarize sensitivity, workload, and trade-offs across evaluated profiles."""
    if total_events == 0:
        return (
            "Dataset contains 0 valid SSH authentication events; all evaluated "
            "configurations produced 0 alerts. Conclusions apply solely to this empty input."
        )

    counts_summary = ", ".join(
        f"{r.profile_name} ({r.config.failure_threshold}/{r.config.window_minutes}m): "
        f"{r.total_alert_count} alerts ({r.unique_incident_count} unique incidents)"
        for r in results
    )

    return (
        f"Evaluated {len(results)} configuration(s) across {total_events} parsed SSH "
        f"authentication event(s) [{counts_summary}]. Stricter settings (lower failure "
        f"thresholds or wider observation windows) increase detection sensitivity toward "
        f"short or slow guessing bursts, but increase analyst triage workload and false-alarm "
        f"risk from ordinary user typing mistakes. More relaxed settings reduce false alarms "
        f"and analyst fatigue, but risk missed detections (false negatives) when attacks stop "
        f"below the threshold. A higher alert count does not automatically indicate better "
        f"detection quality, and no single threshold is universally optimal across all "
        f"environments; these findings apply strictly to the evaluated offline synthetic dataset."
    )


def compare_configurations(
    events: Iterable[ParsedSSHEvent],
    profiles: Sequence[SensitivityProfile | DetectionConfig] | None = None,
    ground_truth: Sequence[GroundTruthIncident] | None = None,
) -> SensitivityComparisonReport:
    """Compare detection outcomes across multiple configurations on identical events.

    Args:
        events: Iterable of `ParsedSSHEvent` records produced by `src.parser`.
        profiles: Optional sequence of `SensitivityProfile` or `DetectionConfig`
            instances. Defaults to `Strict (3/5m)`, `Baseline (5/5m)`, and `Relaxed (8/5m)`.
        ground_truth: Optional sequence of independently labelled `GroundTruthIncident`
            records. When `None`, `TP/FP/FN/Precision/Recall/F1` are reported as `N/A`.

    Returns:
        Immutable `SensitivityComparisonReport` containing per-profile alerts,
        unique incidents, preserved supporting line numbers, evaluation metrics,
        and scoped CyberOps interpretations.
    """
    normalized_profiles = _normalize_profiles(profiles)

    # Snapshot input events into an immutable tuple so every profile runs on identical data
    # without mutating or exhausting caller iterables/lists.
    event_snapshot: tuple[ParsedSSHEvent, ...] = tuple(events)

    profile_results: list[ProfileComparisonResult] = []

    for profile in normalized_profiles:
        threshold_alerts = detect_threshold_breaches(event_snapshot, profile.config)
        sequence_alerts = detect_success_after_failures(event_snapshot, profile.config)
        combined = combine_alerts(threshold_alerts, sequence_alerts)
        incidents = consolidate_alerts_into_incidents(combined)
        metrics = evaluate_against_ground_truth(incidents, ground_truth)

        unique_actors = {(a.source_ip, a.username) for a in combined}
        supporting_lines = sorted(
            {ev.line_number for alert in combined for ev in alert.evidence_events}
        )

        interpretation = _build_profile_interpretation(
            profile=profile,
            threshold_count=len(threshold_alerts),
            sequence_count=len(sequence_alerts),
            unique_incidents=len(incidents),
            metrics=metrics,
        )

        profile_results.append(
            ProfileComparisonResult(
                profile_name=profile.name,
                config=profile.config,
                threshold_alerts=tuple(threshold_alerts),
                sequence_alerts=tuple(sequence_alerts),
                combined_alerts=tuple(combined),
                detected_incidents=tuple(incidents),
                threshold_alert_count=len(threshold_alerts),
                sequence_alert_count=len(sequence_alerts),
                total_alert_count=len(combined),
                unique_incident_count=len(incidents),
                unique_actor_count=len(unique_actors),
                supporting_line_numbers=tuple(supporting_lines),
                metrics=metrics,
                interpretation=interpretation,
            )
        )

    summary_text = build_comparison_interpretation(len(event_snapshot), profile_results)

    return SensitivityComparisonReport(
        total_input_events=len(event_snapshot),
        profile_results=tuple(profile_results),
        summary_interpretation=summary_text,
    )
