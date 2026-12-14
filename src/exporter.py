"""Build a downloadable UTF-8 CSV summary from offline detector alerts."""

import csv
from collections.abc import Iterable
from io import StringIO

from src.models import Alert

CSV_COLUMNS = (
    "alert_id", "rule_id", "rule_name", "severity", "source_ip", "username",
    "failure_count", "first_seen", "last_seen", "threshold", "window_minutes",
    "explanation", "evidence_line_numbers",
)


def _spreadsheet_text(value: str) -> str:
    """Give formula-like cells a visible text prefix that survives CSV quoting."""
    start = value.lstrip().lstrip("\ufeff").lstrip()
    if value.startswith(("\t", "\r", "\n")) or start.startswith(tuple("=+-@＝＋－＠")):
        return "Text: " + value
    return value


def export_alerts_csv(alerts: Iterable[Alert]) -> bytes:
    """Write one row per alert in input order, including headers for empty input."""
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(CSV_COLUMNS)
    for alert in alerts:
        row = (
            alert.alert_id, alert.rule_id, alert.rule_name, alert.severity,
            alert.source_ip, alert.username, alert.failure_count,
            alert.first_seen.isoformat(sep=" "), alert.last_seen.isoformat(sep=" "),
            alert.threshold, alert.window_minutes, alert.explanation,
            ", ".join(str(event.line_number) for event in alert.evidence_events),
        )
        writer.writerow(_spreadsheet_text(cell) if isinstance(cell, str) else cell for cell in row)
    return output.getvalue().encode("utf-8")
