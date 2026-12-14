"""TC-10 checks against detector output and spreadsheet-sensitive text fields."""

import csv
from dataclasses import replace
from io import StringIO

import pytest

from src.config import SYNTHETIC_DATA_DIR
from src.exporter import export_alerts_csv
from src.models import Alert
from src.parser import parse_log_file
from src.sequence_detector import combine_alerts, detect_success_after_failures
from src.threshold_detector import detect_threshold_breaches


@pytest.fixture
def alerts() -> list[Alert]:
    events = parse_log_file(SYNTHETIC_DATA_DIR / "ssh_mixed_realistic.log").events
    return combine_alerts(detect_threshold_breaches(events), detect_success_after_failures(events))


def csv_reader(alerts: list[Alert]) -> csv.DictReader:
    return csv.DictReader(StringIO(export_alerts_csv(alerts).decode("utf-8"), newline=""))


def test_empty_csv_has_headers_only() -> None:
    reader = csv_reader([])
    assert reader.fieldnames == [
        "alert_id", "rule_id", "rule_name", "severity", "source_ip", "username",
        "failure_count", "first_seen", "last_seen", "threshold", "window_minutes",
        "explanation", "evidence_line_numbers",
    ]
    assert list(reader) == []


def test_all_alert_fields_and_original_evidence_references(alerts: list[Alert]) -> None:
    rows = list(csv_reader(alerts))
    assert len(rows) == len(alerts) == 3
    for row, alert in zip(rows, alerts):
        for key in ("alert_id", "rule_id", "rule_name", "severity", "source_ip", "username",
                    "failure_count", "threshold", "window_minutes", "explanation", "first_seen", "last_seen"):
            assert row[key] == str(getattr(alert, key))
        assert [int(n) for n in row["evidence_line_numbers"].split(",")] == [
            event.line_number for event in alert.evidence_events
        ]


def test_csv_round_trip_special_characters(alerts: list[Alert]) -> None:
    explanation = 'First line, "quoted"\r\nSecond line — completed'
    assert list(csv_reader([replace(alerts[0], explanation=explanation)]))[0]["explanation"] == explanation


@pytest.mark.parametrize("username", ["=1", "+1", "-1", "@name", "  =1", "\tname", "\rname", "\nname", "＝1"])
def test_formula_like_user_field_is_exported_as_text(alerts: list[Alert], username: str) -> None:
    alert = replace(alerts[0], username=username)
    assert list(csv_reader([alert]))[0]["username"] == "Text: " + username
    assert alert.username == username
