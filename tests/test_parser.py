"""Automated unit and fixture-acceptance tests for `src.models`, `src.config`, and `src.parser`.

Preserves the genuine Stage 0 environment smoke test and validates Stage 2 SSH
authentication log parsing, timestamp normalization, `invalid user` extraction
(TC-07), malformed-record reporting (TC-05), file-handling errors, and exact
ground-truth counts across all four provisional synthetic log datasets.
"""

from datetime import datetime
import hashlib
import importlib
import os
from pathlib import Path

import pytest

from src.config import (
    DEFAULT_FAILURE_THRESHOLD,
    DEFAULT_REFERENCE_YEAR,
    DEFAULT_WINDOW_MINUTES,
    SYNTHETIC_DATA_DIR,
    create_detection_config,
    validate_positive_int,
    validate_reference_year,
)
from src.models import AUTH_FAILURE, AUTH_SUCCESS, DetectionConfig
from src.parser import (
    ISSUE_INCOMPLETE_AUTH_RECORD,
    ISSUE_INVALID_IP_ADDRESS,
    ISSUE_INVALID_PORT,
    ISSUE_INVALID_TIMESTAMP,
    ISSUE_MALFORMED_HEADER,
    normalize_syslog_timestamp,
    parse_log_file,
    parse_log_line,
    parse_log_lines,
)


# ---------------------------------------------------------------------------
# Stage 0 Genuine Environment Smoke Test (Preserved)
# ---------------------------------------------------------------------------


def test_required_packages_and_scaffold_imports() -> None:
    """Genuine Stage 0 smoke test verifying third-party and scaffold module imports."""
    required_third_party = ("streamlit", "pandas", "plotly", "pytest")
    for package_name in required_third_party:
        module = importlib.import_module(package_name)
        assert module is not None, f"Failed to import required package: {package_name}"
        version = getattr(module, "__version__", None)
        assert isinstance(version, str) and len(version) > 0, (
            f"Package '{package_name}' did not expose a valid __version__ string"
        )

    scaffold_modules = (
        "app",
        "src",
        "src.models",
        "src.config",
        "src.parser",
        "src.threshold_detector",
        "src.sequence_detector",
        "src.comparator",
        "src.exporter",
    )
    for module_name in scaffold_modules:
        imported = importlib.import_module(module_name)
        assert imported is not None, f"Failed to import scaffold module: {module_name}"


# ---------------------------------------------------------------------------
# Configuration & Model Validation Tests
# ---------------------------------------------------------------------------


def test_detection_config_defaults_and_validation() -> None:
    """Verify baseline teaching defaults and rejection of invalid config parameters."""
    cfg = create_detection_config()
    assert cfg.failure_threshold == DEFAULT_FAILURE_THRESHOLD == 5
    assert cfg.window_minutes == DEFAULT_WINDOW_MINUTES == 5
    assert cfg.reference_year == DEFAULT_REFERENCE_YEAR == 2026

    with pytest.raises(ValueError, match="failure_threshold"):
        DetectionConfig(failure_threshold=0)
    with pytest.raises(ValueError, match="window_minutes"):
        DetectionConfig(window_minutes=-3)
    with pytest.raises(ValueError, match="reference_year"):
        DetectionConfig(reference_year=1899)
    with pytest.raises(ValueError, match="reference_year"):
        validate_reference_year(True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="threshold"):
        validate_positive_int(False, "threshold")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Unit Tests for Supported Authentication Categories & Methods
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("auth_method", "expected_ip", "expected_user"),
    [
        ("password", "192.0.2.21", "app_user"),
        ("publickey", "192.0.2.10", "backup_svc"),
    ],
)
def test_successful_authentication_extraction_and_methods(
    auth_method: str,
    expected_ip: str,
    expected_user: str,
) -> None:
    """Verify extraction of successful password and publickey SSH logins."""
    line = (
        f"Nov 14 08:12:24 lab-ssh-01 sshd[10145]: "
        f"Accepted {auth_method} for {expected_user} from {expected_ip} port 50210 ssh2"
    )
    event, issue = parse_log_line(line, line_number=5, reference_year=2026)

    assert issue is None
    assert event is not None
    assert event.line_number == 5
    assert event.raw_line == line
    assert event.timestamp == datetime(2026, 11, 14, 8, 12, 24)
    assert event.source_ip == expected_ip
    assert event.username == expected_user
    assert event.result == AUTH_SUCCESS
    assert event.is_invalid_user is False


def test_failed_authentication_valid_account_extraction() -> None:
    """Verify extraction of a failed SSH password attempt for an existing user."""
    line = "Nov 14 09:20:00 lab-ssh-01 sshd[20201]: Failed password for app_user from 198.51.100.20 port 53101 ssh2"
    event, issue = parse_log_line(line, line_number=7, reference_year=2026)

    assert issue is None
    assert event is not None
    assert event.line_number == 7
    assert event.raw_line == line
    assert event.timestamp == datetime(2026, 11, 14, 9, 20, 0)
    assert event.source_ip == "198.51.100.20"
    assert event.username == "app_user"
    assert event.result == AUTH_FAILURE
    assert event.is_invalid_user is False


def test_invalid_username_extraction_tc07() -> None:
    """TC-07: Verify 'invalid user <name>' extracts '<name>' and sets is_invalid_user=True."""
    line = (
        "Nov 16 08:30:02 lab-ssh-01 sshd[40201]: "
        "Failed password for invalid user guest_temp from 198.51.100.88 port 53201 ssh2"
    )
    event, issue = parse_log_line(line, line_number=7, reference_year=2026)

    assert issue is None
    assert event is not None
    assert event.username == "guest_temp"
    assert event.username not in ("invalid", "user")
    assert event.source_ip == "198.51.100.88"
    assert event.result == AUTH_FAILURE
    assert event.is_invalid_user is True


def test_unsupported_authentication_method_reported_as_issue() -> None:
    """Verify unsupported sshd auth methods are reported as malformed/incomplete records."""
    line = "Nov 14 10:00:00 lab-ssh-01 sshd[20999]: Accepted hostbased for app_user from 192.0.2.10 port 51000 ssh2"
    event, issue = parse_log_line(line, line_number=1, reference_year=2026)

    assert event is None
    assert issue is not None
    assert issue.issue_type == ISSUE_INCOMPLETE_AUTH_RECORD


# ---------------------------------------------------------------------------
# Timestamp Normalization & Single-Digit Date Tests
# ---------------------------------------------------------------------------


def test_space_padded_single_digit_date_and_raw_preservation() -> None:
    """Verify RFC 3164 double-space single-digit days parse and preserve raw spacing."""
    line = "Nov  4 08:00:10 lab-ssh-01 sshd[10101]: Accepted publickey for backup_svc from 192.0.2.10 port 49100 ssh2\n"
    event, issue = parse_log_line(line, line_number=1, reference_year=2025)

    assert issue is None
    assert event is not None
    assert event.timestamp == datetime(2025, 11, 4, 8, 0, 10)
    # Double space in 'Nov  4' must remain intact while trailing '\n' is stripped.
    assert event.raw_line == line.rstrip("\n")
    assert "Nov  4" in event.raw_line


def test_leap_year_timestamp_normalization() -> None:
    """Verify Feb 29 is valid in a leap reference year (2024) and rejected in 2026."""
    ts = normalize_syslog_timestamp("Feb", "29", "12:30:00", reference_year=2024)
    assert ts == datetime(2024, 2, 29, 12, 30, 0)

    leap_line = "Feb 29 12:30:00 lab-ssh-01 sshd[1001]: Failed password for app_user from 192.0.2.10 port 50001 ssh2"
    event_2024, issue_2024 = parse_log_line(leap_line, line_number=1, reference_year=2024)
    assert event_2024 is not None and issue_2024 is None

    event_2026, issue_2026 = parse_log_line(leap_line, line_number=1, reference_year=2026)
    assert event_2026 is None
    assert issue_2026 is not None
    assert issue_2026.issue_type == ISSUE_INVALID_TIMESTAMP


# ---------------------------------------------------------------------------
# Malformed & Ignored Line Handling Tests (TC-05)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("malformed_line", "expected_issue_type"),
    [
        (
            "Feb 30 11:01:00 lab-ssh-01 sshd[30102]: Failed password for app_user from 198.51.100.50 port 51001 ssh2",
            ISSUE_INVALID_TIMESTAMP,
        ),
        (
            "Nov 15 25:61:00 lab-ssh-01 sshd[30103]: Failed password for app_user from 198.51.100.50 port 51002 ssh2",
            ISSUE_INVALID_TIMESTAMP,
        ),
        (
            "Xyz 15 11:12:00 lab-ssh-01 sshd[30135]: Accepted password for app_user from 192.0.2.21 port 51030 ssh2",
            ISSUE_INVALID_TIMESTAMP,
        ),
        (
            "Nov 15 11:06:15 lab-ssh-01 sshd[30115]: Failed password for deploy_bot from 999.999.999.999 port 51010 ssh2",
            ISSUE_INVALID_IP_ADDRESS,
        ),
        (
            "Nov 16 08:45:05 lab-ssh-01 sshd[40251]: Failed password for app_user from 256.300.1.1 port 53300 ssh2",
            ISSUE_INVALID_IP_ADDRESS,
        ),
        (
            "Nov 15 11:08:00 lab-ssh-01 sshd[30121]: Failed password for  from 198.51.100.50 port 51021 ssh2",
            ISSUE_INCOMPLETE_AUTH_RECORD,
        ),
        (
            "Nov 15 11:08:00 lab-ssh-01 sshd[30121]: Failed password for invalid user from 198.51.100.50 port 51021 ssh2",
            ISSUE_INCOMPLETE_AUTH_RECORD,
        ),
        (
            "Nov 15 11:02:10 lab-ssh-01 sshd[30104]: Failed password for app_user",
            ISSUE_INCOMPLETE_AUTH_RECORD,
        ),
        (
            "Nov 15 11:02:10 lab-ssh-01 sshd[30104]: Failed password for app_user from 198.51.100.50 port 70000 ssh2",
            ISSUE_INVALID_PORT,
        ),
        (
            "@@CORRUPTED_LOG_FRAGMENT_NO_HEADER_sshd_Failed_password@@",
            ISSUE_MALFORMED_HEADER,
        ),
    ],
)
def test_malformed_records_isolated_without_crashing_tc05(
    malformed_line: str,
    expected_issue_type: str,
) -> None:
    """TC-05: Verify invalid timestamps, bad IPs, missing fields, and truncated lines produce ParseIssue."""
    event, issue = parse_log_line(malformed_line, line_number=42, reference_year=2026)

    assert event is None
    assert issue is not None
    assert issue.line_number == 42
    assert issue.raw_line == malformed_line
    assert issue.issue_type == expected_issue_type
    assert len(issue.reason) > 0


@pytest.mark.parametrize(
    "ignored_line",
    [
        "",
        "\n",
        "   \t  \r\n",
        "Nov  4 08:05:01 lab-ssh-01 CRON[10120]: (root) CMD (/usr/local/bin/healthcheck.sh)",
        "Nov  4 10:00:00 lab-ssh-01 systemd[1]: Finished Daily apt download activities.",
        "Nov 15 11:10:00 lab-ssh-01 sudo[30130]: lab_operator : TTY=pts/0 ; PWD=/var/log ; USER=root ; COMMAND=/bin/ls",
        "Nov  4 08:00:10 lab-ssh-01 sshd[10101]: pam_unix(sshd:session): session opened for user backup_svc(uid=1002) by (uid=0)",
        "Nov 15 11:08:05 lab-ssh-01 sshd[30121]: Received disconnect from 198.51.100.50 port 51021:11: Bye Bye [preauth]",
        "Nov 16 10:20:12 lab-ssh-01 sshd[40501]: Disconnected from invalid user old_ftp 192.0.2.60 port 54500 [preauth]",
    ],
)
def test_blank_and_non_authentication_lines_are_ignored(ignored_line: str) -> None:
    """Verify blank lines, non-SSH daemons, and sshd session teardown lines are ignored."""
    event, issue = parse_log_line(ignored_line, line_number=3, reference_year=2026)
    assert event is None
    assert issue is None


# ---------------------------------------------------------------------------
# File Handling, Empty Files, Unreadable Inputs & Summary Consistency Tests
# ---------------------------------------------------------------------------


def test_empty_file_returns_zero_counts(tmp_path: Path) -> None:
    """Verify an empty 0-byte log file parses cleanly with all summary counts equal to 0."""
    empty_log = tmp_path / "empty.log"
    empty_log.write_text("", encoding="utf-8")

    result = parse_log_file(empty_log)
    assert result.events == []
    assert result.issues == []
    assert result.summary.total_lines == 0
    assert result.summary.valid_events == 0
    assert result.summary.malformed_lines == 0
    assert result.summary.ignored_lines == 0
    assert result.summary.successful_logins == 0
    assert result.summary.failed_logins == 0
    assert result.summary.invalid_user_attempts == 0


def test_missing_directory_and_unreadable_file_errors(tmp_path: Path) -> None:
    """Verify missing paths, directory paths, and unreadable files raise clear OS errors."""
    missing_path = tmp_path / "does_not_exist.log"
    with pytest.raises(FileNotFoundError):
        parse_log_file(missing_path)

    with pytest.raises(IsADirectoryError):
        parse_log_file(tmp_path)

    # Verify unreadable file permissions raise PermissionError on non-root POSIX sessions.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        locked_file = tmp_path / "unreadable.log"
        locked_file.write_text("Nov 14 09:00:00 lab-ssh-01 sshd[1]: Failed password\n", encoding="utf-8")
        locked_file.chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                parse_log_file(locked_file)
        finally:
            locked_file.chmod(0o644)


def test_line_numbers_and_summary_statistics_on_mixed_stream() -> None:
    """Verify 1-based line numbers and exact summary totals across interleaved records."""
    lines = [
        "",
        "Nov 14 09:00:10 lab-ssh-01 sshd[10]: Failed password for invalid user guest_temp from 198.51.100.10 port 51001 ssh2\n",
        "@@BAD_LINE@@\n",
        "Nov 14 09:01:00 lab-ssh-01 sshd[11]: Accepted password for app_user from 192.0.2.15 port 51002 ssh2\n",
    ]
    result = parse_log_lines(lines, reference_year=2026)

    assert result.summary.total_lines == 4
    assert result.summary.valid_events == 2
    assert result.summary.malformed_lines == 1
    assert result.summary.ignored_lines == 1
    assert result.summary.successful_logins == 1
    assert result.summary.failed_logins == 1
    assert result.summary.invalid_user_attempts == 1

    assert [event.line_number for event in result.events] == [2, 4]
    assert [issue.line_number for issue in result.issues] == [3]


# ---------------------------------------------------------------------------
# Stage 1 Provisional Synthetic Dataset Acceptance Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "filename",
        "expected_total",
        "expected_valid",
        "expected_malformed",
        "expected_ignored",
        "expected_success",
        "expected_failed",
        "expected_invalid_user",
    ),
    [
        ("ssh_benign_only.log", 12, 9, 0, 3, 5, 4, 1),
        ("ssh_bruteforce_seq.log", 30, 30, 0, 0, 2, 28, 9),
        ("ssh_malformed_edge.log", 15, 3, 7, 5, 2, 1, 0),
        ("ssh_mixed_realistic.log", 40, 29, 3, 8, 6, 23, 8),
    ],
)
def test_provisional_synthetic_datasets_match_ground_truth(
    filename: str,
    expected_total: int,
    expected_valid: int,
    expected_malformed: int,
    expected_ignored: int,
    expected_success: int,
    expected_failed: int,
    expected_invalid_user: int,
) -> None:
    """Validate all four Stage 1 synthetic datasets against documented ground-truth counts."""
    dataset_path = SYNTHETIC_DATA_DIR / filename
    before_hash = hashlib.sha256(dataset_path.read_bytes()).hexdigest()

    result = parse_log_file(dataset_path, reference_year=2026)

    # Confirm the parser never mutates input files on disk.
    after_hash = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
    assert before_hash == after_hash

    summary = result.summary
    assert summary.total_lines == expected_total
    assert summary.valid_events == expected_valid
    assert summary.malformed_lines == expected_malformed
    assert summary.ignored_lines == expected_ignored
    assert summary.successful_logins == expected_success
    assert summary.failed_logins == expected_failed
    assert summary.invalid_user_attempts == expected_invalid_user

    # Verify mathematical invariants and raw-line fidelity for every parsed record.
    assert summary.total_lines == summary.valid_events + summary.malformed_lines + summary.ignored_lines
    assert summary.valid_events == summary.successful_logins + summary.failed_logins
    raw_file_lines = dataset_path.read_text(encoding="utf-8").splitlines()
    for event in result.events:
        assert raw_file_lines[event.line_number - 1] == event.raw_line
    for issue in result.issues:
        assert raw_file_lines[issue.line_number - 1] == issue.raw_line


def test_aggregate_synthetic_dataset_totals_and_exact_malformed_lines() -> None:
    """Verify aggregate totals (97 lines: 71 valid, 10 malformed, 16 ignored) and exact issue lines."""
    fixtures = (
        "ssh_benign_only.log",
        "ssh_bruteforce_seq.log",
        "ssh_malformed_edge.log",
        "ssh_mixed_realistic.log",
    )
    results = {name: parse_log_file(SYNTHETIC_DATA_DIR / name, reference_year=2026) for name in fixtures}

    assert sum(r.summary.total_lines for r in results.values()) == 97
    assert sum(r.summary.valid_events for r in results.values()) == 71
    assert sum(r.summary.malformed_lines for r in results.values()) == 10
    assert sum(r.summary.ignored_lines for r in results.values()) == 16
    assert sum(r.summary.successful_logins for r in results.values()) == 15
    assert sum(r.summary.failed_logins for r in results.values()) == 56
    assert sum(r.summary.invalid_user_attempts for r in results.values()) == 18

    assert [i.line_number for i in results["ssh_malformed_edge.log"].issues] == [2, 3, 5, 7, 10, 12, 14]
    assert [e.line_number for e in results["ssh_malformed_edge.log"].events] == [1, 8, 15]
    assert [i.line_number for i in results["ssh_mixed_realistic.log"].issues] == [15, 16, 33]
