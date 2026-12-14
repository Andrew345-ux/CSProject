"""Shared data models for SSH Sentinel (Project P6).

Defines strongly typed dataclasses representing parsed SSH authentication
events, line-level parse issues, file-level parse summaries, detection
configurations, and security alerts. Contains data structures only (no
detection algorithms).
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

AuthResult = Literal["FAILURE", "SUCCESS"]

AUTH_FAILURE: AuthResult = "FAILURE"
AUTH_SUCCESS: AuthResult = "SUCCESS"
VALID_AUTH_RESULTS: tuple[AuthResult, ...] = (AUTH_FAILURE, AUTH_SUCCESS)


@dataclass(frozen=True)
class ParsedSSHEvent:
    """Normalized SSH authentication event preserving original log evidence."""

    line_number: int
    raw_line: str
    timestamp: datetime
    source_ip: str
    username: str
    result: AuthResult
    is_invalid_user: bool = False


@dataclass(frozen=True)
class ParseIssue:
    """Diagnostic record for a malformed log line isolated during parsing."""

    line_number: int
    raw_line: str
    issue_type: str
    reason: str


@dataclass(frozen=True)
class ParseSummary:
    """Aggregate line and authentication statistics for a parsed log dataset."""

    total_lines: int
    valid_events: int
    malformed_lines: int
    ignored_lines: int
    successful_logins: int
    failed_logins: int
    invalid_user_attempts: int


@dataclass(frozen=True)
class ParseResult:
    """Complete output returned by the SSH log parser for an input source."""

    events: list[ParsedSSHEvent]
    issues: list[ParseIssue]
    summary: ParseSummary


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable parameters for rolling-window and sequence detection.

    Note:
        Default values represent configurable teaching baselines rather than
        universal security standards. Validation is performed on construction.
    """

    failure_threshold: int = 5
    window_minutes: int = 5
    reference_year: int = 2026

    def __post_init__(self) -> None:
        """Validate configuration fields upon initialization."""
        if isinstance(self.failure_threshold, bool) or not isinstance(self.failure_threshold, int):
            raise ValueError("failure_threshold must be an integer.")
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1.")

        if isinstance(self.window_minutes, bool) or not isinstance(self.window_minutes, int):
            raise ValueError("window_minutes must be an integer.")
        if self.window_minutes < 1:
            raise ValueError("window_minutes must be at least 1.")

        if isinstance(self.reference_year, bool) or not isinstance(self.reference_year, int):
            raise ValueError("reference_year must be an integer.")
        if not (1970 <= self.reference_year <= 9999):
            raise ValueError("reference_year must be between 1970 and 9999.")


@dataclass(frozen=True)
class Alert:
    """Explainable security alert backed by original parsed SSH log events.

    Defined in Stage 2 to support the modular architecture; alert generation
    logic will be implemented in Stages 3 and 4.
    """

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    source_ip: str
    username: str
    first_seen: datetime
    last_seen: datetime
    failure_count: int
    threshold: int
    window_minutes: int
    explanation: str
    evidence_events: list[ParsedSSHEvent] = field(default_factory=list)
