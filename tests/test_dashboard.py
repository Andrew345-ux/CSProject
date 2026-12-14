"""Stage 6 integration checks using Streamlit's built-in widget test runner."""

import pytest
from streamlit.testing.v1 import AppTest

from src.config import PROJECT_ROOT, SYNTHETIC_DATA_DIR


@pytest.fixture
def dashboard() -> AppTest:
    return AppTest.from_file(str(PROJECT_ROOT / "app.py"), default_timeout=40).run()


@pytest.mark.parametrize("fixture, expected", [
    ("ssh_benign_only.log", (12, 9, 5, 4, 0, 0, 0, 3)),
    ("ssh_bruteforce_seq.log", (30, 30, 2, 28, 3, 2, 0, 0)),
    ("ssh_malformed_edge.log", (15, 3, 2, 1, 0, 0, 7, 5)),
    ("ssh_mixed_realistic.log", (40, 29, 6, 23, 3, 2, 3, 8)),
])
def test_fixture_overview_and_quality(dashboard: AppTest, fixture: str, expected: tuple[int, ...]) -> None:
    dashboard.selectbox[0].select(fixture).run()
    dashboard.button[0].click().run()
    assert not dashboard.exception
    assert [tab.label for tab in dashboard.tabs] == [
        "Overview", "Security Alerts & Evidence", "Threshold Sensitivity Analysis", "Log Explorer & Data Quality",
    ]
    metrics = {m.label: int(m.value) for m in dashboard.metric}
    labels = ("Total log lines", "Valid events", "Successful logins", "Failed logins", "Security alerts",
              "Detected incidents", "Malformed records", "Ignored records")
    assert tuple(metrics[label] for label in labels) == expected
    assert dashboard.get("download_button")[0].proto.url.endswith(".csv")
    assert len(dashboard.get("plotly_chart")) == 3


def test_inspect_filter_and_reanalyze(dashboard: AppTest) -> None:
    dashboard.selectbox[0].select("ssh_mixed_realistic.log").run()
    dashboard.button[0].click().run()
    alerts, comparison, explorer = dashboard.tabs[1:]
    assert comparison.dataframe[0].value["Total alerts"].tolist() == [4, 3, 0]
    assert comparison.dataframe[1].value["F1"].tolist() == ["N/A"] * 3
    assert explorer.dataframe[-1].value["Line"].tolist() == [15, 16, 33]
    alerts.selectbox[0].select("HIGH").run()
    assert dashboard.tabs[1].selectbox[1].value == "SEQ-0001"
    assert "34  Nov 16 10:06:05" in dashboard.code[0].value
    dashboard.tabs[3].multiselect[0].select("SUCCESS").run()
    assert len(dashboard.tabs[3].dataframe[0].value) == 6
    dashboard.number_input[0].set_value(4).run()
    assert not dashboard.tabs and not dashboard.get("download_button")
    dashboard.button[0].click().run()
    assert dashboard.tabs[2].dataframe[0].value.iloc[-1]["Profile"] == "Selected"
    dashboard.sidebar.selectbox[0].select("ssh_benign_only.log").run()
    assert not dashboard.tabs


def test_upload_input_handling(dashboard: AppTest) -> None:
    dashboard.radio[0].set_value("Local upload").run()
    dashboard.button[0].click().run()
    assert dashboard.error and not dashboard.tabs
    for content, expected in [(b"", "empty"), (b"broken header\n", "No valid")]:
        dashboard.get("file_uploader")[0].upload("ssh_benign_only.log", content).run()
        dashboard.button[0].click().run()
        assert expected in dashboard.warning[0].value
        assert dashboard.tabs[2].dataframe[1].value["TP"].tolist() == ["N/A"] * 3
    dashboard.get("file_uploader")[0].upload("binary.log", b"\xff").run()
    dashboard.button[0].click().run()
    assert "UTF-8" in dashboard.error[0].value
    assert not dashboard.tabs and not dashboard.exception


def test_valid_upload_and_reference_year(dashboard: AppTest) -> None:
    dashboard.radio[0].set_value("Local upload").run()
    data = (SYNTHETIC_DATA_DIR / "ssh_mixed_realistic.log").read_bytes()
    dashboard.get("file_uploader")[0].upload("ssh_benign_only.log", data).run()
    dashboard.number_input[2].set_value(2024).run()
    dashboard.button[0].click().run()
    assert not dashboard.exception
    assert dashboard.tabs[2].dataframe[1].value["TP"].tolist() == ["N/A"] * 3
    assert dashboard.tabs[3].dataframe[0].value["Timestamp"].str.startswith("2024").all()
    assert dashboard.tabs[1].dataframe[0].value["Alert ID"].size == 3


def test_widget_configuration_bounds(dashboard: AppTest) -> None:
    threshold, window, year = dashboard.number_input
    assert threshold.proto.min == window.proto.min == 1
    assert year.proto.min == 1970 and year.proto.max == 9999
