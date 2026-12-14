"""Offline SSH authentication log parser for SSH Sentinel (Project P6).

Converts raw RFC 3164 Linux OpenSSH (`sshd`) log records into validated
`ParsedSSHEvent` objects while preserving 1-based line numbers and original raw
log text, normalizing year-less timestamps with a configurable reference year,
skipping benign non-authentication lines, and isolating malformed records into
`ParseIssue` diagnostics without crashing.

This module uses Python standard-library modules only and remains completely
independent of Streamlit, Pandas, and Plotly.
"""

from collections.abc import Iterable
from datetime import datetime
import ipaddress
from pathlib import Path
import re

from src.config import DEFAULT_REFERENCE_YEAR, validate_positive_int, validate_reference_year
from src.models import (
    AUTH_FAILURE,
    AUTH_SUCCESS,
    AuthResult,
    ParsedSSHEvent,
    ParseIssue,
    ParseResult,
    ParseSummary,
)

# Explicit English RFC 3164 month table avoids OS locale (`LC_TIME`) failures
# when running on machines configured with non-English locales.
SYSLOG_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Issue category constants for structured ParseIssue diagnostics
ISSUE_MALFORMED_HEADER: str = "MALFORMED_HEADER"
ISSUE_INVALID_TIMESTAMP: str = "INVALID_TIMESTAMP"
ISSUE_INCOMPLETE_AUTH_RECORD: str = "INCOMPLETE_AUTH_RECORD"
ISSUE_INVALID_IP_ADDRESS: str = "INVALID_IP_ADDRESS"
ISSUE_INVALID_PORT: str = "INVALID_PORT"
ISSUE_UNSUPPORTED_SSHD_RECORD: str = "UNSUPPORTED_SSHD_RECORD"

# Routine operational sshd prefixes that do not express a login outcome (Ignored)
IGNORED_SSHD_PREFIXES: tuple[str, ...] = (
    "pam_unix(sshd:session):",
    "Received disconnect from ",
    "Disconnected from ",
    "Connection closed by ",
    "Server listening on ",
)

# Matches RFC 3164 header: "<Mmm> <dd> <HH:MM:SS> <hostname> <process>[<pid>]: <message>"
# `\s+` after month handles both space-padded single-digit days ("Nov  4") and two-digit days ("Nov 14").
SYSLOG_HEADER_PATTERN: re.Pattern[str] = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# Matches supported failed authentication messages (both existing accounts and 'invalid user <name>')
SSHD_FAILED_PATTERN: re.Pattern[str] = re.compile(
    r"^Failed\s+(?P<method>password)\s+for\s+"
    r"(?:(?P<invalid_prefix>invalid\s+user)\s+)?"
    r"(?P<username>\S+)\s+from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)\s+ssh2\s*$"
)

# Matches supported successful authentication messages ('Accepted password' and 'Accepted publickey')
SSHD_ACCEPTED_PATTERN: re.Pattern[str] = re.compile(
    r"^Accepted\s+(?P<method>password|publickey)\s+for\s+"
    r"(?P<username>\S+)\s+from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)\s+ssh2\s*$"
)


def normalize_syslog_timestamp(
    month: str,
    day_str: str,
    time_str: str,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> datetime:
    """Convert year-less RFC 3164 syslog date/time tokens into a `datetime` object.

    Args:
        month: Three-letter English month abbreviation (e.g., "Nov").
        day_str: Day-of-month string (e.g., "4" or "14").
        time_str: 24-hour clock string in "HH:MM:SS" format.
        reference_year: Calendar year injected when omitted by syslog.

    Returns:
        Normalized `datetime` instance.

    Raises:
        ValueError: If `reference_year`, `month`, `day_str`, or `time_str` is invalid.
    """
    validated_year = validate_reference_year(reference_year)

    month_number = SYSLOG_MONTHS.get(month)
    if month_number is None:
        raise ValueError(f"Unrecognized syslog month abbreviation '{month}'.")

    time_parts = time_str.split(":")
    if len(time_parts) != 3:
        raise ValueError(f"Invalid time format '{time_str}'; expected HH:MM:SS.")

    try:
        day = int(day_str)
        hour, minute, second = (int(part) for part in time_parts)
        return datetime(validated_year, month_number, day, hour, minute, second)
    except ValueError as exc:
        raise ValueError(
            f"Invalid calendar timestamp '{month} {day_str} {time_str}' "
            f"for reference year {validated_year}: {exc}"
        ) from exc


def validate_ip_address(raw_ip: str) -> str:
    """Validate an IPv4 or IPv6 address string and return its canonical form.

    Args:
        raw_ip: Candidate IP token extracted from an `sshd` message.

    Returns:
        Normalized IP string produced by `ipaddress.ip_address`.

    Raises:
        ValueError: If `raw_ip` is not a valid IPv4 or IPv6 address.
    """
    try:
        return str(ipaddress.ip_address(raw_ip))
    except ValueError as exc:
        raise ValueError(f"Invalid source IP address '{raw_ip}'.") from exc


def validate_port(port_str: str) -> int:
    """Validate that a TCP port string represents an integer in 1..65535."""
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid TCP port '{port_str}'.") from exc

    if not (1 <= port <= 65535):
        raise ValueError(f"TCP port {port} is outside the valid range 1..65535.")
    return port


def is_ignored_sshd_message(message: str) -> bool:
    """Return True if an `sshd` message is routine session/disconnect noise."""
    return message.startswith(IGNORED_SSHD_PREFIXES)


def parse_log_line(
    raw_line: str,
    line_number: int,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> tuple[ParsedSSHEvent | None, ParseIssue | None]:
    """Parse a single SSH log line into an event, a parse issue, or an ignored result.

    Classification outcomes:
        - `(ParsedSSHEvent, None)` -> Valid SSH authentication event.
        - `(None, ParseIssue)`     -> Malformed record isolated for data-quality reporting.
        - `(None, None)`           -> Ignored record (blank line, non-sshd daemon, or sshd session noise).

    Args:
        raw_line: Single raw text line from a log file.
        line_number: 1-based line index in the source file.
        reference_year: Configurable year applied to year-less syslog timestamps.

    Returns:
        A `(event, issue)` tuple following the three mutually exclusive classifications.
    """
    validate_positive_int(line_number, "line_number")
    validated_year = validate_reference_year(reference_year)

    # Strip trailing newline characters only; preserve original leading/internal spacing verbatim.
    preserved_line = raw_line.rstrip("\r\n")

    # 1. Blank or whitespace-only lines are safely ignored.
    if preserved_line.strip() == "":
        return (None, None)

    # 2. Match outer RFC 3164 syslog header.
    header_match = SYSLOG_HEADER_PATTERN.match(preserved_line)
    if header_match is None:
        return (
            None,
            ParseIssue(
                line_number=line_number,
                raw_line=preserved_line,
                issue_type=ISSUE_MALFORMED_HEADER,
                reason="Line does not match RFC 3164 syslog header format.",
            ),
        )

    # 3. Validate and normalize the syslog timestamp before trusting the record.
    try:
        timestamp = normalize_syslog_timestamp(
            month=header_match.group("month"),
            day_str=header_match.group("day"),
            time_str=header_match.group("time"),
            reference_year=validated_year,
        )
    except ValueError as exc:
        return (
            None,
            ParseIssue(
                line_number=line_number,
                raw_line=preserved_line,
                issue_type=ISSUE_INVALID_TIMESTAMP,
                reason=str(exc),
            ),
        )

    # 4. Non-sshd system daemons (e.g., CRON, systemd, sudo) are safely ignored.
    process_name = header_match.group("process")
    if process_name != "sshd":
        return (None, None)

    message = header_match.group("message")

    # 5. Routine sshd session/disconnect housekeeping messages are safely ignored.
    if is_ignored_sshd_message(message):
        return (None, None)

    # 6. Match supported sshd authentication outcome patterns.
    auth_match = SSHD_FAILED_PATTERN.match(message)
    result: AuthResult
    is_invalid_user: bool

    if auth_match is not None:
        result = AUTH_FAILURE
        is_invalid_user = auth_match.group("invalid_prefix") is not None
    else:
        auth_match = SSHD_ACCEPTED_PATTERN.match(message)
        if auth_match is not None:
            result = AUTH_SUCCESS
            is_invalid_user = False
        else:
            # Distinguish truncated/incomplete Failed/Accepted lines from unknown sshd messages.
            if message.startswith(("Failed", "Accepted")):
                return (
                    None,
                    ParseIssue(
                        line_number=line_number,
                        raw_line=preserved_line,
                        issue_type=ISSUE_INCOMPLETE_AUTH_RECORD,
                        reason=(
                            "Incomplete, truncated, or unsupported sshd authentication "
                            "outcome record."
                        ),
                    ),
                )
            return (
                None,
                ParseIssue(
                    line_number=line_number,
                    raw_line=preserved_line,
                    issue_type=ISSUE_UNSUPPORTED_SSHD_RECORD,
                    reason="Unrecognized sshd record format.",
                ),
            )

    # 7. Validate extracted IP address and TCP port.
    try:
        source_ip = validate_ip_address(auth_match.group("source_ip"))
    except ValueError as exc:
        return (
            None,
            ParseIssue(
                line_number=line_number,
                raw_line=preserved_line,
                issue_type=ISSUE_INVALID_IP_ADDRESS,
                reason=str(exc),
            ),
        )

    try:
        validate_port(auth_match.group("port"))
    except ValueError as exc:
        return (
            None,
            ParseIssue(
                line_number=line_number,
                raw_line=preserved_line,
                issue_type=ISSUE_INVALID_PORT,
                reason=str(exc),
            ),
        )

    event = ParsedSSHEvent(
        line_number=line_number,
        raw_line=preserved_line,
        timestamp=timestamp,
        source_ip=source_ip,
        username=auth_match.group("username"),
        result=result,
        is_invalid_user=is_invalid_user,
    )
    return (event, None)


def parse_log_lines(
    lines: Iterable[str],
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> ParseResult:
    """Parse an iterable of raw log lines and compute dynamic summary statistics.

    Args:
        lines: Iterable yielding raw log lines (such as an open file handle or list).
        reference_year: Calendar year injected into year-less syslog timestamps.

    Returns:
        `ParseResult` containing parsed events, malformed line issues, and summary counts.
    """
    validated_year = validate_reference_year(reference_year)

    events: list[ParsedSSHEvent] = []
    issues: list[ParseIssue] = []
    total_lines = 0
    ignored_lines = 0
    successful_logins = 0
    failed_logins = 0
    invalid_user_attempts = 0

    for line_number, raw_line in enumerate(lines, start=1):
        total_lines += 1
        event, issue = parse_log_line(
            raw_line=raw_line,
            line_number=line_number,
            reference_year=validated_year,
        )
        if event is not None:
            events.append(event)
            if event.result == AUTH_SUCCESS:
                successful_logins += 1
            else:
                failed_logins += 1
            if event.is_invalid_user:
                invalid_user_attempts += 1
        elif issue is not None:
            issues.append(issue)
        else:
            ignored_lines += 1

    summary = ParseSummary(
        total_lines=total_lines,
        valid_events=len(events),
        malformed_lines=len(issues),
        ignored_lines=ignored_lines,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        invalid_user_attempts=invalid_user_attempts,
    )
    return ParseResult(events=events, issues=issues, summary=summary)


def parse_log_file(
    file_path: str | Path,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> ParseResult:
    """Read an offline SSH authentication log file safely and parse all records.

    Args:
        file_path: Path to the local SSH `.log` or `.txt` file.
        reference_year: Calendar year injected into year-less syslog timestamps.

    Returns:
        `ParseResult` with parsed events, isolated malformed records, and summary counts.

    Raises:
        ValueError: If `reference_year` is invalid.
        FileNotFoundError: If `file_path` does not exist.
        IsADirectoryError: If `file_path` points to a directory rather than a file.
        OSError: If the file cannot be opened or read due to permissions or I/O failure.
    """
    validated_year = validate_reference_year(reference_year)
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"SSH authentication log file not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Expected a log file path, but received a directory: {path}")

    # `errors="replace"` prevents binary/encoding corruption from crashing file ingestion.
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_log_lines(handle, reference_year=validated_year)
