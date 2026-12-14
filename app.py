"""SSH Sentinel dashboard for offline authentication log analysis."""

from io import StringIO

import pandas as pd
import plotly.express as px
import streamlit as st

from src import config
from src.comparator import (
    ProfileComparisonResult, SensitivityComparisonReport, SensitivityProfile,
    build_default_profiles, compare_configurations,
)
from src.exporter import export_alerts_csv
from src.models import DetectionConfig, ParseResult
from src.parser import parse_log_file, parse_log_lines

TABS = ("Overview", "Security Alerts & Evidence", "Threshold Sensitivity Analysis",
        "Log Explorer & Data Quality")
COLORS = {"SUCCESS": "#5DD6C0", "FAILURE": "#90B4EE", "MEDIUM": "#E9B85B", "HIGH": "#F47E79"}


def compare_profiles(parsed: ParseResult, settings: DetectionConfig,
                     verified_benign: bool) -> SensitivityComparisonReport:
    """Include the sidebar configuration alongside the three teaching profiles."""
    profiles = build_default_profiles(settings.reference_year)
    if all(profile.config != settings for profile in profiles):
        profiles.append(SensitivityProfile("Selected", settings))
    labels = [] if verified_benign else None
    return compare_configurations(parsed.events, profiles, ground_truth=labels)


def clear_analysis() -> None:
    """Remove the previous run whenever a sidebar input changes."""
    st.session_state.pop("analysis", None)


def sidebar() -> None:
    """Read local input and store the completed run in this session."""
    st.header("SSH Sentinel")
    source = st.radio("Data source", ["Synthetic fixture", "Local upload"], on_change=clear_analysis)
    fixture = None
    upload = None
    if source == "Synthetic fixture":
        files = sorted(path.name for path in config.SYNTHETIC_DATA_DIR.glob("*.log"))
        fixture = st.selectbox("Synthetic dataset", files, on_change=clear_analysis)
    else:
        upload = st.file_uploader("Synthetic or instructor-approved text log", type=["log", "txt"],
                                  on_change=clear_analysis)
    name = fixture or (upload.name if upload is not None else None)
    st.text(f"Selected source: {name or 'No file selected'}")
    threshold = st.number_input("Failure threshold", min_value=1, value=config.DEFAULT_FAILURE_THRESHOLD,
                                on_change=clear_analysis)
    window = st.number_input("Time window (minutes)", min_value=1, value=config.DEFAULT_WINDOW_MINUTES,
                             on_change=clear_analysis)
    year = st.number_input("Reference year", config.MIN_REFERENCE_YEAR, config.MAX_REFERENCE_YEAR,
                           config.DEFAULT_REFERENCE_YEAR, on_change=clear_analysis)
    if not st.button("Analyze Logs", type="primary"):
        return
    clear_analysis()
    try:
        settings = config.create_detection_config(threshold, window, year)
        if fixture:
            parsed = parse_log_file(config.SYNTHETIC_DATA_DIR / fixture, year)
        elif upload is not None:
            content = upload.getvalue().decode("utf-8-sig")
            if "\x00" in content:
                raise ValueError("The upload contains binary data. Choose a UTF-8 text log.")
            parsed = parse_log_lines(StringIO(content, newline=None), year)
        else:
            raise ValueError("Select a fixture or upload a log before analysis.")
        report = compare_profiles(parsed, settings, fixture == "ssh_benign_only.log")
        st.session_state.analysis = (name, settings, parsed, report)
    except UnicodeDecodeError:
        st.error("The upload could not be read as UTF-8 text.")
    except OverflowError:
        st.error("The time window is too large. Enter a smaller number of minutes.")
    except (OSError, ValueError) as error:
        st.error(str(error))


def overview(parsed: ParseResult, active: ProfileComparisonResult) -> None:
    """Show counts and charts for the selected run."""
    summary = parsed.summary
    for row in [
        [("Total log lines", summary.total_lines), ("Valid events", summary.valid_events),
         ("Successful logins", summary.successful_logins)],
        [("Failed logins", summary.failed_logins), ("Security alerts", active.total_alert_count),
         ("Detected incidents", active.unique_incident_count)],
    ]:
        for column, (label, count) in zip(st.columns(3), row):
            column.metric(label, count, border=True)
    st.write(f"The rules produced {active.threshold_alert_count} repeated-failure alerts and "
             f"{active.sequence_alert_count} success-after-failures alerts. Alerts for the same "
             "source and user can share evidence and count toward one incident.")
    charts = {
        "Authentication outcomes": {"SUCCESS": summary.successful_logins, "FAILURE": summary.failed_logins},
        "Alerts by severity": {"MEDIUM": active.threshold_alert_count, "HIGH": active.sequence_alert_count},
    }
    for column, (title, counts) in zip(st.columns(2), charts.items()):
        chart = px.bar(x=list(counts), y=list(counts.values()), color=list(counts),
                       color_discrete_map=COLORS, title=title, text_auto=True,
                       labels={"x": "", "y": "Count"})
        column.plotly_chart(chart.update_layout(showlegend=False, height=290))


def alert_evidence(active: ProfileComparisonResult) -> None:
    """Filter the alert table and inspect the original evidence for one alert."""
    st.caption("Alerts are indicators that require analyst investigation. A login after failures "
               "can also be an authorized user recovering access.")
    st.download_button("Download all alerts (CSV)", export_alerts_csv(active.combined_alerts),
                       file_name="ssh-sentinel-alerts.csv", mime="text/csv")
    if not active.combined_alerts:
        st.info("No alerts matched these detection settings.")
        return
    severity = st.selectbox("Severity", ["All", "MEDIUM", "HIGH"])
    alerts = [a for a in active.combined_alerts if severity == "All" or a.severity == severity]
    if not alerts:
        st.info("No alerts match this severity.")
        return
    st.dataframe([{"Alert ID": a.alert_id, "Rule": a.rule_name, "Severity": a.severity,
                   "Source IP": a.source_ip, "Username": a.username, "Failures": a.failure_count,
                   "First seen": a.first_seen.isoformat(sep=" "), "Last seen": a.last_seen.isoformat(sep=" ")}
                  for a in alerts], hide_index=True)
    by_id = {a.alert_id: a for a in alerts}
    selected = by_id[st.selectbox("Inspect alert", list(by_id))]
    st.text(selected.explanation)
    st.caption(f"Rule {selected.rule_id} · {selected.threshold} failures in {selected.window_minutes} minutes")
    st.code("\n".join(f"{event.line_number:>4}  {event.raw_line}" for event in selected.evidence_events),
            language=None, wrap_lines=True)


def sensitivity(report: SensitivityComparisonReport) -> None:
    """Compare rule output and explain the availability of incident-level scores."""
    rows = pd.DataFrame(report.to_summary_rows())
    counts = rows[["profile_name", "failure_threshold", "window_minutes", "threshold_alerts",
                   "sequence_alerts", "total_alerts", "unique_incidents"]].copy()
    counts.columns = ["Profile", "Failures", "Minutes", "Threshold alerts", "Sequence alerts",
                      "Total alerts", "Incidents"]
    st.dataframe(counts, hide_index=True)
    chart = px.bar(counts, x="Profile", y=["Threshold alerts", "Sequence alerts"],
                   barmode="group", title="Alerts by profile and rule", text_auto=True,
                   labels={"value": "Alerts", "variable": "Rule"},
                   color_discrete_sequence=[COLORS["MEDIUM"], COLORS["HIGH"]])
    st.plotly_chart(chart)
    strict, baseline, relaxed = report.profile_results[:3]
    st.write(f"With a {baseline.config.window_minutes}-minute window, the Strict profile flags "
             f"{strict.unique_incident_count} incidents for review, Baseline flags "
             f"{baseline.unique_incident_count}, and Relaxed flags {relaxed.unique_incident_count}. "
             "A lower threshold can pick up shorter bursts, including ordinary typing mistakes.")
    st.subheader("Incident-level evaluation")
    scores = rows[["profile_name", "tp", "fp", "fn", "precision", "recall", "f1_score"]].copy()
    scores.columns = ["Profile", "TP", "FP", "FN", "Precision", "Recall", "F1"]
    st.dataframe(scores, hide_index=True)
    if report.profile_results[0].metrics.evaluation_available:
        st.caption("This bundled fixture describes only benign activity. Detected incidents count as "
                   "false positives. N/A indicates an undefined ratio.")
    else:
        st.caption("N/A means this file has no complete independent incident labels for evaluation.")


def log_explorer(parsed: ParseResult) -> None:
    """Show parse quality and filter structured events without altering the analysis."""
    summary = parsed.summary
    for column, (label, count) in zip(st.columns(3), [
        ("Valid records", summary.valid_events), ("Malformed records", summary.malformed_lines),
        ("Ignored records", summary.ignored_lines),
    ]):
        column.metric(label, count, border=True)
    st.subheader("Authentication events")
    results = st.multiselect("Authentication result", ["SUCCESS", "FAILURE"], placeholder="All results")
    users = st.multiselect("Username", sorted({e.username for e in parsed.events}), placeholder="All users")
    rows = [{"Line": e.line_number, "Timestamp": e.timestamp.isoformat(sep=" "), "Source IP": e.source_ip,
             "Username": e.username, "Result": e.result, "Invalid user": e.is_invalid_user}
            for e in parsed.events if (not results or e.result in results) and (not users or e.username in users)]
    if rows:
        st.dataframe(rows, hide_index=True)
    else:
        st.info("No authentication events match this view.")
    st.subheader("Malformed records")
    if parsed.issues:
        st.dataframe([{"Line": issue.line_number, "Reason": issue.reason, "Original log line": issue.raw_line}
                      for issue in parsed.issues], hide_index=True)
    else:
        st.caption("No malformed records found.")


def main() -> None:
    """Render tabs for the last completed analysis in this session."""
    st.set_page_config(page_title="SSH Sentinel", layout="wide")
    with st.sidebar:
        sidebar()
    st.title("SSH authentication analysis")
    if "analysis" not in st.session_state:
        st.info("Choose a local data source and select Analyze Logs to view results.")
        return
    name, settings, parsed, report = st.session_state.analysis
    active = next(profile for profile in report.profile_results if profile.config == settings)
    st.text(f"{name}  ·  {active.profile_name}  ·  {settings.failure_threshold} failures in "
            f"{settings.window_minutes} minutes  ·  Reference year {settings.reference_year}")
    if not parsed.summary.total_lines:
        st.warning("The selected file is empty.")
    elif not parsed.events:
        st.warning("No valid authentication events were found. See Log Explorer & Data Quality.")
    tabs = st.tabs(TABS)
    with tabs[0]:
        overview(parsed, active)
    with tabs[1]:
        alert_evidence(active)
    with tabs[2]:
        sensitivity(report)
    with tabs[3]:
        log_explorer(parsed)


if __name__ == "__main__":
    main()
