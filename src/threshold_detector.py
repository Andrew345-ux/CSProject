"""Configurable rolling-window SSH authentication failure detector (Stage 3).

Implements Project 6's first mandatory detection rule (`RULE-BF-01`):
identifying repeated failed SSH authentication attempts per `(source_ip, username)`
within a configurable rolling time window.

Design principles:
    - Independent `(source_ip, username)` grouping so unrelated hosts and accounts
      never cross-contaminate failure counts.
    - Chronological sorting by `(timestamp, line_number)` without mutating input lists.
    - Inclusive rolling time window: `[current_time - window_minutes, current_time]`.
    - Overlapping-window burst consolidation to prevent duplicate alert flooding for a
      single continuous burst while keeping separated bursts distinct.
    - Defensive CyberOps framing: default parameters (`5 failures / 5 minutes`) are
      configurable educational settings, and alerts represent indicators requiring
      human analyst review rather than definitive proof of compromise.

This module uses Python standard-library modules only and remains completely
independent of Streamlit, Pandas, Plotly, and parser regular expressions.
"""

from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from datetime import timedelta

from src.config import create_detection_config
from src.models import AUTH_FAILURE, Alert, DetectionConfig, ParsedSSHEvent

THRESHOLD_RULE_ID: str = "RULE-BF-01"
THRESHOLD_RULE_NAME: str = "Repeated SSH Authentication Failures"
THRESHOLD_ALERT_SEVERITY: str = "MEDIUM"
THRESHOLD_ALERT_PREFIX: str = "BF"


def _ensure_valid_config(config: DetectionConfig | None) -> DetectionConfig:
    """Return a validated `DetectionConfig`, applying baseline defaults when None."""
    if config is None:
        return create_detection_config()
    if not isinstance(config, DetectionConfig):
        raise TypeError(
            f"Expected config to be a DetectionConfig instance or None, got {type(config).__name__}."
        )
    return config


def group_failed_events(
    events: Iterable[ParsedSSHEvent],
) -> dict[tuple[str, str], list[ParsedSSHEvent]]:
    """Filter failed SSH events, sort chronologically, and group by `(source_ip, username)`.

    Args:
        events: Iterable of parsed SSH authentication events (may be unordered).

    Returns:
        Dictionary mapping `(source_ip, username)` keys to chronologically sorted
        lists of failed `ParsedSSHEvent` records. Does not mutate input collections.
    """
    failed_only = [event for event in events if event.result == AUTH_FAILURE]
    failed_only.sort(key=lambda ev: (ev.timestamp, ev.line_number))

    grouped: dict[tuple[str, str], list[ParsedSSHEvent]] = defaultdict(list)
    for event in failed_only:
        key = (event.source_ip, event.username)
        grouped[key].append(event)

    return dict(grouped)


def find_threshold_breach_incidents(
    group_failures: Sequence[ParsedSSHEvent],
    config: DetectionConfig,
) -> list[list[ParsedSSHEvent]]:
    """Identify consolidated rolling-window threshold-breach incidents for one `(IP, user)` group.

    Time-window boundary rule:
        Uses an inclusive rolling window of `window_minutes`. Given the current
        event at timestamp `T`, any earlier event at `t` satisfies the window when
        `0 <= (T - t) <= timedelta(minutes=config.window_minutes)`. Events strictly
        older than `T - window_delta` are evicted from the left of the deque.

    Duplicate-alert prevention (overlapping-window consolidation):
        When `len(window) >= config.failure_threshold`, the active window represents
        a threshold breach. If the breaching window shares one or more events with
        the currently open incident, new events in the window extend that existing
        incident instead of emitting redundant alerts on every subsequent attempt.
        Once all events from the previous incident have aged out of the rolling
        window without overlap, a later breach starts a new independent incident.

    Args:
        group_failures: Chronologically sorted failed events for a single `(source_ip, username)`.
        config: Validated detection configuration.

    Returns:
        List of incident event lists, each containing the ordered `ParsedSSHEvent`
        records supporting one distinct threshold-breach alert.
    """
    if not group_failures:
        return []

    window_delta = timedelta(minutes=config.window_minutes)
    window: deque[ParsedSSHEvent] = deque()

    incidents: list[list[ParsedSSHEvent]] = []
    active_incident: list[ParsedSSHEvent] | None = None
    active_event_ids: set[int] = set()

    for event in group_failures:
        while window and (event.timestamp - window[0].timestamp) > window_delta:
            window.popleft()

        window.append(event)

        if len(window) >= config.failure_threshold:
            overlaps_active = (
                active_incident is not None
                and any(id(win_event) in active_event_ids for win_event in window)
            )
            if overlaps_active and active_incident is not None:
                for win_event in window:
                    if id(win_event) not in active_event_ids:
                        active_incident.append(win_event)
                        active_event_ids.add(id(win_event))
            else:
                active_incident = list(window)
                active_event_ids = {id(win_event) for win_event in window}
                incidents.append(active_incident)

    return incidents


def build_threshold_explanation(
    source_ip: str,
    username: str,
    incident_events: Sequence[ParsedSSHEvent],
    config: DetectionConfig,
) -> str:
    """Create a plain-language defensive CyberOps explanation for a threshold breach."""
    failure_count = len(incident_events)
    first_seen = incident_events[0].timestamp
    last_seen = incident_events[-1].timestamp
    span_seconds = int((last_seen - first_seen).total_seconds())
    line_refs = ", ".join(str(ev.line_number) for ev in incident_events)

    account_context = (
        f"non-existent/invalid username '{username}'"
        if all(ev.is_invalid_user for ev in incident_events)
        else f"username '{username}'"
    )

    return (
        f"Detected {failure_count} failed SSH login attempts from source IP {source_ip} "
        f"targeting {account_context} within {span_seconds} seconds "
        f"({first_seen.strftime('%Y-%m-%d %H:%M:%S')} to {last_seen.strftime('%Y-%m-%d %H:%M:%S')}; "
        f"log lines: {line_refs}). This meets or exceeds the configured educational baseline "
        f"threshold of {config.failure_threshold} failures within a {config.window_minutes}-minute "
        f"rolling window. Analyst review is required to distinguish automated password guessing "
        f"from benign user typing errors or misconfigured scripts; this alert is an indicator "
        f"for investigation, not definitive proof of compromise."
    )


def detect_threshold_breaches(
    events: Iterable[ParsedSSHEvent],
    config: DetectionConfig | None = None,
) -> list[Alert]:
    """Detect rolling-window SSH failure threshold breaches across parsed log events.

    Args:
        events: Iterable of `ParsedSSHEvent` records produced by `src.parser`.
        config: Optional `DetectionConfig` controlling `failure_threshold` and
            `window_minutes`. Defaults to baseline teaching configuration (`5 / 5m`).

    Returns:
        Deterministically ordered list of explainable `Alert` objects, each linked
        to its original supporting `ParsedSSHEvent` records.
    """
    validated_config = _ensure_valid_config(config)
    grouped_failures = group_failed_events(events)
    if not grouped_failures:
        return []

    raw_incidents: list[tuple[str, str, list[ParsedSSHEvent]]] = []
    for (source_ip, username), group_events in grouped_failures.items():
        group_incidents = find_threshold_breach_incidents(group_events, validated_config)
        for incident_events in group_incidents:
            raw_incidents.append((source_ip, username, incident_events))

    # Sort deterministically by incident start, end, source IP, username, and first line number.
    raw_incidents.sort(
        key=lambda item: (
            item[2][0].timestamp,
            item[2][-1].timestamp,
            item[0],
            item[1],
            item[2][0].line_number,
        )
    )

    alerts: list[Alert] = []
    for index, (source_ip, username, incident_events) in enumerate(raw_incidents, start=1):
        alert_id = f"{THRESHOLD_ALERT_PREFIX}-{index:04d}"
        explanation = build_threshold_explanation(
            source_ip=source_ip,
            username=username,
            incident_events=incident_events,
            config=validated_config,
        )
        alerts.append(
            Alert(
                alert_id=alert_id,
                rule_id=THRESHOLD_RULE_ID,
                rule_name=THRESHOLD_RULE_NAME,
                severity=THRESHOLD_ALERT_SEVERITY,
                source_ip=source_ip,
                username=username,
                first_seen=incident_events[0].timestamp,
                last_seen=incident_events[-1].timestamp,
                failure_count=len(incident_events),
                threshold=validated_config.failure_threshold,
                window_minutes=validated_config.window_minutes,
                explanation=explanation,
                evidence_events=list(incident_events),
            )
        )

    return alerts
