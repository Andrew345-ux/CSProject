"""Success-after-repeated-failures SSH sequence detection engine (Stage 4).

Implements Project 6's second mandatory defensive detection rule (`RULE-SEQ-02`):
identifying successful SSH authentication events (`AUTH_SUCCESS`) that occur for
the same `(source_ip, username)` immediately following repeated failed attempts
(`>= failure_threshold`) within a configurable rolling time window.

Key design decisions:
    - Independent `(source_ip, username)` grouping: failures and successes are
      correlated strictly within the same source IP and target username pair.
    - Chronological ordering: events are sorted into a new list by
      `(timestamp, line_number)` without mutating caller data, ensuring same-second
      records preserve original file sequence.
    - Inclusive rolling window: preceding failed attempts at timestamp `t` qualify
      for a successful login at `T` when `0 <= (T - t) <= timedelta(minutes=window_minutes)`.
    - Duplicate-alert prevention & streak reset: a successful authentication
      completes the current login attempt cycle and clears the active failure
      buffer for `(source_ip, username)`, preventing duplicate `RULE-SEQ-02`
      alerts on subsequent routine SSH/SCP sessions when no new failure burst
      occurred.
    - Coexistence with `RULE-BF-01`: uses distinct `SEQ-xxxx` alert IDs,
      `RULE-SEQ-02`, and `HIGH` severity without overwriting `MEDIUM` threshold
      alerts (`BF-xxxx`).
    - Defensive CyberOps framing: alerts are higher-priority indicators requiring
      analyst investigation (distinguishing credential compromise from legitimate
      password recovery after typos), not definitive proof of compromise.

This module uses Python standard-library modules only and remains completely
independent of Streamlit, Pandas, and Plotly.
"""

from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from datetime import timedelta

from src.config import create_detection_config
from src.models import AUTH_FAILURE, AUTH_SUCCESS, Alert, DetectionConfig, ParsedSSHEvent

SEQUENCE_RULE_ID: str = "RULE-SEQ-02"
SEQUENCE_RULE_NAME: str = "Successful SSH Login After Repeated Failures"
SEQUENCE_ALERT_SEVERITY: str = "HIGH"
SEQUENCE_ALERT_PREFIX: str = "SEQ"


def _ensure_valid_config(config: DetectionConfig | None) -> DetectionConfig:
    """Return a validated `DetectionConfig`, applying baseline defaults when None."""
    if config is None:
        return create_detection_config()
    if not isinstance(config, DetectionConfig):
        raise TypeError(
            f"Expected config to be a DetectionConfig instance or None, got {type(config).__name__}."
        )
    return config


def group_events_by_actor(
    events: Iterable[ParsedSSHEvent],
) -> dict[tuple[str, str], list[ParsedSSHEvent]]:
    """Sort all authentication events chronologically and group by `(source_ip, username)`.

    Args:
        events: Iterable of parsed SSH authentication events (both `FAILURE` and `SUCCESS`).

    Returns:
        Dictionary mapping `(source_ip, username)` tuples to chronologically ordered
        lists of `ParsedSSHEvent` records without mutating caller collections.
    """
    ordered_events = list(events)
    ordered_events.sort(key=lambda ev: (ev.timestamp, ev.line_number))

    grouped: dict[tuple[str, str], list[ParsedSSHEvent]] = defaultdict(list)
    for event in ordered_events:
        key = (event.source_ip, event.username)
        grouped[key].append(event)

    return dict(grouped)


def find_sequence_incidents(
    group_events: Sequence[ParsedSSHEvent],
    config: DetectionConfig,
) -> list[tuple[list[ParsedSSHEvent], ParsedSSHEvent]]:
    """Find qualifying `(preceding_failures, success_event)` sequences for one `(IP, user)` group.

    Workflow:
        1. Maintain a rolling `deque` of recent `AUTH_FAILURE` events.
        2. Before processing each event at timestamp `T`, evict failures strictly
           older than `T - timedelta(minutes=config.window_minutes)`.
        3. Append `AUTH_FAILURE` events to the rolling buffer.
        4. When an `AUTH_SUCCESS` event arrives:
           - If `len(failure_window) >= config.failure_threshold`, record a
             qualifying sequence pairing all in-window failures with the success event.
           - Clear `failure_window` so the completed login resets the failure streak
             and prevents duplicate sequence alerts on subsequent normal logins.

    Args:
        group_events: Chronologically sorted events for a single `(source_ip, username)`.
        config: Validated detection configuration.

    Returns:
        List of `(preceding_failures, success_event)` tuples.
    """
    if not group_events:
        return []

    window_delta = timedelta(minutes=config.window_minutes)
    failure_window: deque[ParsedSSHEvent] = deque()
    qualifying_sequences: list[tuple[list[ParsedSSHEvent], ParsedSSHEvent]] = []

    for event in group_events:
        while failure_window and (event.timestamp - failure_window[0].timestamp) > window_delta:
            failure_window.popleft()

        if event.result == AUTH_FAILURE:
            failure_window.append(event)
        elif event.result == AUTH_SUCCESS:
            if len(failure_window) >= config.failure_threshold:
                qualifying_sequences.append((list(failure_window), event))
            failure_window.clear()

    return qualifying_sequences


def build_sequence_explanation(
    source_ip: str,
    username: str,
    preceding_failures: Sequence[ParsedSSHEvent],
    success_event: ParsedSSHEvent,
    config: DetectionConfig,
) -> str:
    """Create a plain-language HIGH-priority CyberOps explanation for a sequence alert."""
    failure_count = len(preceding_failures)
    first_seen = preceding_failures[0].timestamp
    last_seen = success_event.timestamp
    span_seconds = int((last_seen - first_seen).total_seconds())
    failure_lines = ", ".join(str(ev.line_number) for ev in preceding_failures)

    return (
        f"High-priority sequence detected: successful SSH login for username '{username}' "
        f"from source IP {source_ip} at {last_seen.strftime('%Y-%m-%d %H:%M:%S')} "
        f"(log line {success_event.line_number}) immediately followed {failure_count} failed "
        f"login attempts within {span_seconds} seconds (failures from "
        f"{first_seen.strftime('%Y-%m-%d %H:%M:%S')}; failed log lines: {failure_lines}). "
        f"This satisfies the configured educational rule of at least "
        f"{config.failure_threshold} failures followed by a successful login within a "
        f"{config.window_minutes}-minute rolling window. Urgent analyst review is required "
        f"to determine whether valid credentials were guessed after brute-force attempts or "
        f"an authorized user entered the correct credential after repeated typing mistakes; "
        f"this alert is a high-priority indicator for investigation, not definitive proof "
        f"of account compromise."
    )


def detect_success_after_failures(
    events: Iterable[ParsedSSHEvent],
    config: DetectionConfig | None = None,
) -> list[Alert]:
    """Detect `success-after-repeated-failures` SSH sequences across parsed log events.

    Args:
        events: Iterable of `ParsedSSHEvent` records produced by `src.parser`.
        config: Optional `DetectionConfig` controlling `failure_threshold` and
            `window_minutes`. Defaults to baseline teaching configuration (`5 / 5m`).

    Returns:
        Deterministically ordered list of `HIGH` severity `Alert` objects (`SEQ-xxxx`),
        each containing the preceding failed events plus the culminating successful
        authentication event in `evidence_events`.
    """
    validated_config = _ensure_valid_config(config)
    grouped_events = group_events_by_actor(events)
    if not grouped_events:
        return []

    raw_sequences: list[tuple[str, str, list[ParsedSSHEvent], ParsedSSHEvent]] = []
    for (source_ip, username), actor_events in grouped_events.items():
        actor_sequences = find_sequence_incidents(actor_events, validated_config)
        for preceding_failures, success_event in actor_sequences:
            raw_sequences.append((source_ip, username, preceding_failures, success_event))

    # Sort deterministically by first failure timestamp, success timestamp, IP, username, and success line.
    raw_sequences.sort(
        key=lambda item: (
            item[2][0].timestamp,
            item[3].timestamp,
            item[0],
            item[1],
            item[3].line_number,
        )
    )

    alerts: list[Alert] = []
    for index, (source_ip, username, preceding_failures, success_event) in enumerate(
        raw_sequences, start=1
    ):
        alert_id = f"{SEQUENCE_ALERT_PREFIX}-{index:04d}"
        explanation = build_sequence_explanation(
            source_ip=source_ip,
            username=username,
            preceding_failures=preceding_failures,
            success_event=success_event,
            config=validated_config,
        )
        evidence = [*preceding_failures, success_event]
        alerts.append(
            Alert(
                alert_id=alert_id,
                rule_id=SEQUENCE_RULE_ID,
                rule_name=SEQUENCE_RULE_NAME,
                severity=SEQUENCE_ALERT_SEVERITY,
                source_ip=source_ip,
                username=username,
                first_seen=preceding_failures[0].timestamp,
                last_seen=success_event.timestamp,
                failure_count=len(preceding_failures),
                threshold=validated_config.failure_threshold,
                window_minutes=validated_config.window_minutes,
                explanation=explanation,
                evidence_events=evidence,
            )
        )

    return alerts


def combine_alerts(
    threshold_alerts: Iterable[Alert],
    sequence_alerts: Iterable[Alert],
) -> list[Alert]:
    """Merge threshold (`BF-xxxx`) and sequence (`SEQ-xxxx`) alerts non-destructively.

    Preserves every threshold and sequence alert without identifier collisions or
    overwrites, returning a new chronologically sorted list.

    Raises:
        ValueError: If duplicate `alert_id` values exist across the combined inputs.
    """
    combined = [*threshold_alerts, *sequence_alerts]
    seen_ids: set[str] = set()
    for alert in combined:
        if alert.alert_id in seen_ids:
            raise ValueError(f"Duplicate alert_id collision detected: '{alert.alert_id}'.")
        seen_ids.add(alert.alert_id)

    combined.sort(key=lambda a: (a.first_seen, a.last_seen, a.source_ip, a.username, a.alert_id))
    return combined
