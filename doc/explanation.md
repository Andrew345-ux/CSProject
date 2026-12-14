# Detailed Explanation of Project Stages & Detection States: SSH Sentinel (P6)

**Project:** P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)  
**Interface:** Offline Four-Tab Streamlit Dashboard (`Python 3.14.0`, `~/venv`)  
**Current implementation status** — Stages 0–7 are complete on provisional fixtures. Instructor-data acceptance, the technical report and the live demonstration are pending.

> Related documentation in `doc/`:
> - [plan.md](./plan.md) — Master project plan, architecture, rubric alignment, and team roles.
> - [steps.md](./steps.md) — Official stage-by-stage development roadmap (`Stage 0` through `Stage 9`).
> - [TEST_PLAN.md](./TEST_PLAN.md) — Stage 0 smoke test verification and planned test matrix (`TC-00` – `TC-10`).

---

## Part 1: Internal Software & Detection State Machine

When **SSH Sentinel** analyzes an offline SSH authentication log file, each line and event sequence transitions deterministically through **six runtime states**. Structuring the application around explicit states keeps the code modular, testable with `pytest`, and straightforward for students to explain during the live demonstration.

```mermaid
stateDiagram-v2
    [*] --> State1_RawInput: Read local approved/synthetic .log file
    State1_RawInput --> State2A_NonSSHIgnored: Unrelated system line (e.g., CRON, systemd)
    State1_RawInput --> State2B_MalformedIssue: Corrupted sshd auth line or invalid timestamp
    State1_RawInput --> State3_NormalizedEvent: Valid sshd authentication match (src/parser.py)

    State2A_NonSSHIgnored --> State6_DashboardAndExport: Counted in Tab 4 Data Quality summary
    State2B_MalformedIssue --> State6_DashboardAndExport: Reported in Tab 4 Malformed Records table

    State3_NormalizedEvent --> State4_RollingWindow: Sort by timestamp & partition by (source_ip, username)
    State4_RollingWindow --> State5A_BelowThreshold: In-window failures < threshold (normal/isolated typo)
    State4_RollingWindow --> State5B_ThresholdAlert: In-window failures >= threshold (src/threshold_detector.py)
    State4_RollingWindow --> State5C_SequenceAlert: Accepted login after >= threshold in-window failures (src/sequence_detector.py)
    State3_NormalizedEvent --> State5D_SensitivityComparison: Multi-profile evaluation (src/comparator.py)

    State5B_ThresholdAlert --> State6_DashboardAndExport: Attach raw lines + plain-language explanation
    State5C_SequenceAlert --> State6_DashboardAndExport: Attach raw lines + Higher-Priority Review status
    State5D_SensitivityComparison --> State6_DashboardAndExport: Tab 3 comparative table & Plotly chart
    State6_DashboardAndExport --> [*]: 4-Tab Streamlit Dashboard (app.py) & CSV Export (src/exporter.py)
```

### Summary of Runtime States

| Runtime State | Target Module | Input | Planned Processing Logic | Output |
|---|---|---|---|---|
| **1. Raw Input State (Implemented)** | `src/parser.py` | Local `.log` file | `parse_log_file()` reads UTF-8 text safely offline (`errors="replace"`) and `parse_log_lines()` assigns a 1-based `line_number` alongside untouched `raw_line` (trailing `\r\n` stripped only). | `(line_number, raw_line)` |
| **2. Parse Isolation State (Implemented)** | `src/parser.py` | `(line_number, raw_line)` | `parse_log_line()` returns `(None, None)` for blank lines, non-`sshd` daemons, and routine `sshd` session notices; captures corrupted headers, bad dates, incomplete auth records, bad IPs, or bad ports as `ParseIssue` objects without crashing. | `ParseIssue` objects |
| **3. Normalized Event State (Implemented)** | `src/parser.py`, `src/models.py` | Matched `sshd` auth line | Extracts `timestamp`, `source_ip`, `username` (including `invalid user` attempts), `result` (`FAILURE` / `SUCCESS`), and `is_invalid_user`; normalizes year-less timestamps via explicit English month mapping + `reference_year`. | `ParsedSSHEvent` objects |
| **4. Rolling-Window State (Implemented)** | `src/threshold_detector.py` | `ParsedSSHEvent` iterable | `group_failed_events()` filters `FAILURE` events, sorts by `(timestamp, line_number)` without mutating input, and `find_threshold_breach_incidents()` maintains an isolated inclusive `deque` `[T - window_minutes, T]` per `(source_ip, username)`. | Consolidated breach incidents |
| **5. Alert & Sensitivity State (Implemented)** | `src/threshold_detector.py`, `src/sequence_detector.py`, `src/comparator.py` | Active window + current event | `detect_threshold_breaches()` (`RULE-BF-01`, `MEDIUM`), `detect_success_after_failures()` (`RULE-SEQ-02`, `HIGH`), `combine_alerts()`, and `compare_configurations()` (multi-profile sensitivity & incident-level metric evaluation) are Implemented while preserving original evidence references. | `Alert` & `SensitivityComparisonReport` |
| **6. Dashboard & Export State (Implemented)** | `app.py`, `src/exporter.py` | Alerts, events, parse issues, comparisons | Renders the four Streamlit tabs (`Overview`, `Security Alerts & Evidence`, `Threshold Sensitivity Analysis`, `Log Explorer & Data Quality`) and generates downloadable CSV summaries. | Interactive UI & `.csv` summary |

---

## Part 2: Stage-by-Stage Technical & CyberOps Explanations (`Stages 0 – 9`)

---

### Stage 0: Environment Setup & Project Scaffolding (Completed)
- **What Was Done:** Verified the Git repository and existing Python `3.14.0` virtual environment (`~/venv`), created the modular `src/`, `tests/`, `data/`, `exports/`, and `.streamlit/` structure, disabled Streamlit telemetry (`gatherUsageStats = false`), installed and verified `streamlit==1.68.0`, `pandas==3.1.2`, `plotly==7.2.0`, and `pytest==9.2.0`, passed the genuine `TC-00` import smoke test, and verified local Streamlit startup on `app.py`.
- **Why It Matters:** Keeps parsing, detection, comparison, export, and Streamlit rendering decoupled from day one so every student owns an isolated module and `pytest` can validate backend logic independently of the browser UI.

---

### Stage 0.1: Project Documentation Alignment (Completed)
- **What Was Done:** Pinned validated package versions in `requirements.txt` and unified `README.md`, `doc/plan.md`, `doc/steps.md`, `doc/explanation.md`, and `doc/TEST_PLAN.md` around the final `SSH Sentinel` four-tab Streamlit architecture and Threshold Sensitivity Analysis enhancement.
- **Why It Matters:** Eliminates conflicting architectural assumptions before writing Stage 1 data specifications or Stage 2 code.

---

### Stage 1: Approved Log Format Inspection & Synthetic Dataset Preparation (Provisional Completed — Pending Instructor Dataset)
- **What Was Done:** Defined the provisional RFC 3164 OpenSSH grammar in `data/DATA_DICTIONARY.md`, authored four deterministic offline synthetic fixtures (`ssh_benign_only.log`, `ssh_bruteforce_seq.log`, `ssh_malformed_edge.log`, `ssh_mixed_realistic.log`) using fictional usernames and RFC 5737 documentation-reserved IPs only, and recorded expected parser and rule outputs in `data/synthetic/EXPECTED_RESULTS.md`. `data/approved_samples/` remains untouched awaiting the official instructor dataset.
- **CyberOps & Technical Nuance:**
  OpenSSH logs authentication failures differently depending on whether the target username exists on the host:
  ```text
  Nov 14 09:12:04 web-srv-01 sshd[14210]: Failed password for ubuntu from 198.51.100.45 port 51322 ssh2
  Nov 14 09:12:06 web-srv-01 sshd[14212]: Failed password for invalid user admin from 198.51.100.45 port 51328 ssh2
  Nov 14 09:13:10 web-srv-01 sshd[14255]: Accepted password for ubuntu from 198.51.100.45 port 51400 ssh2
  ```
  - A naive pattern expecting a single word after `for` misreads `invalid user admin` as username `"invalid"` or `"user"`. Inspecting the exact approved format first ensures the parser handles both valid and `invalid user` records accurately (`TC-07`).
  - All synthetic records must use fictional usernames and non-routable RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 (`10.0.0.0/8`) addresses.
- **Viva Q&A Prep:**
  - *Q: Why use offline approved and synthetic datasets instead of capturing live SSH attack traffic?*  
    *A:* Offline approved and synthetic logs uphold Section 3.3 safety and privacy boundaries (zero live network exposure or real credentials) while providing deterministic ground truth to verify exact expected versus actual alert counts.

---

### Stage 2: Data Models & Log Parser (Completed — Student 1)
- **Implemented Classes (`src/models.py`):**
  - `ParsedSSHEvent(line_number, raw_line, timestamp, source_ip, username, result, is_invalid_user)` — Immutable frozen dataclass representing one validated SSH authentication attempt.
  - `ParseIssue(line_number, raw_line, issue_type, reason)` — Immutable diagnostic record for malformed lines (`MALFORMED_HEADER`, `INVALID_TIMESTAMP`, `INCOMPLETE_AUTH_RECORD`, `INVALID_IP_ADDRESS`, `INVALID_PORT`, `UNSUPPORTED_SSHD_RECORD`).
  - `ParseSummary(total_lines, valid_events, malformed_lines, ignored_lines, successful_logins, failed_logins, invalid_user_attempts)` & `ParseResult(events, issues, summary)` — Structured parser outputs.
  - `DetectionConfig(failure_threshold=5, window_minutes=5, reference_year=2026)` (with `__post_init__` validation) & `Alert(...)` — Shared models ready for Stages 3–4.
- **Implemented Configuration Validators (`src/config.py`):**
  - `validate_reference_year(reference_year) -> int`, `validate_positive_int(value, setting_name) -> int`, and `create_detection_config(...) -> DetectionConfig` (explicitly rejecting booleans and out-of-range numbers with clear `ValueError` messages).
- **Implemented Parser Functions & Workflow (`src/parser.py`):**
  - `normalize_syslog_timestamp(month, day_str, time_str, reference_year) -> datetime`: Uses an explicit English `SYSLOG_MONTHS` dictionary (`Jan`–`Dec`) rather than OS-locale-dependent `strptime("%b")`, ensuring identical behavior on non-English locales while validating calendar dates (including leap years) against `reference_year`.
  - `validate_ip_address(raw_ip) -> str` & `validate_port(port_str) -> int`: Validate IPv4/IPv6 tokens via `ipaddress.ip_address()` and TCP ports in `1..65535`.
  - `is_ignored_sshd_message(message) -> bool`: Filters routine non-outcome `sshd` operational lines (`pam_unix(sshd:session):`, `Received disconnect`, `Disconnected from`, `Connection closed by`, `Server listening on`).
  - `parse_log_line(raw_line, line_number, reference_year) -> tuple[ParsedSSHEvent | None, ParseIssue | None]`: Evaluates one line through a 7-step pipeline returning `(event, None)` for valid records, `(None, issue)` for malformed records, and `(None, None)` for ignored records while preserving original spacing verbatim.
  - `parse_log_lines(lines, reference_year) -> ParseResult` & `parse_log_file(file_path, reference_year) -> ParseResult`: Stream local files safely (`encoding="utf-8", errors="replace"`), raising clear `FileNotFoundError`, `IsADirectoryError`, or `PermissionError` for invalid file paths while computing dynamic summary totals.
- **Regular Expression Design:**
  1. `SYSLOG_HEADER_PATTERN`: Captures `month`, `day` (allowing `\s+` for space-padded single-digit days like `Nov  4`), `time` (`HH:MM:SS`), `hostname`, `process`, optional `[pid]`, and `message`.
  2. `SSHD_FAILED_PATTERN`: Matches `Failed password for (?:invalid user )?<username> from <source_ip> port <port> ssh2`, capturing the optional `invalid user` prefix separately so `<username>` always holds the actual attempted account name (`TC-07`).
  3. `SSHD_ACCEPTED_PATTERN`: Matches `Accepted (?:password|publickey) for <username> from <source_ip> port <port> ssh2`.
- **Actual Validation Results & Current Limitations:**
  - Verified with `pytest -v` in `~/venv` (`36 passed in 1.74s`), matching all four provisional fixtures identically (`97` total lines: `71` valid, `10` malformed, `16` ignored; `15` successes, `56` failures, `18` `invalid user` attempts).
  - *Current Limitations & Pending Reconciliation:* Tailored to the provisional RFC 3164 `sshd` grammar; ISO-8601 headers, year-rollover (`Dec 31 → Jan 1`) logs, and additional OpenSSH failure phrasings remain subject to verification once the instructor-approved dataset is delivered in `data/approved_samples/`.
- **Viva Q&A Prep (Student 1):**
  - *Q: How does your parser prevent a corrupted log line or non-English system locale from breaking ingestion?*  
    *A:* `SYSLOG_MONTHS` maps English RFC 3164 month names explicitly without relying on `LC_TIME`, and `parse_log_line()` catches header, date, IP, and port validation errors cleanly into `ParseIssue` records so subsequent valid lines still parse normally (`TC-05`).

---

### Stage 3: Threshold Detection Engine (Completed — Student 2)
- **Implemented Functions & Signatures (`src/threshold_detector.py`):**
  - `group_failed_events(events: Iterable[ParsedSSHEvent]) -> dict[tuple[str, str], list[ParsedSSHEvent]]`: Filters for `result == "FAILURE"` (ignoring `SUCCESS` events), sorts into a fresh chronological list by `(timestamp, line_number)` without mutating caller inputs, and partitions failures independently by `(source_ip, username)`.
  - `find_threshold_breach_incidents(group_failures: Sequence[ParsedSSHEvent], config: DetectionConfig) -> list[list[ParsedSSHEvent]]`: Evaluates an **inclusive rolling time window** (`0 <= (T - t) <= timedelta(minutes=config.window_minutes)`) using `collections.deque`. Events strictly older than `T - window_delta` (e.g., `301s > 300s`) are popped from the left, while events exactly on the boundary (`300s == 300s`) remain included.
  - `build_threshold_explanation(source_ip, username, incident_events, config) -> str`: Produces a plain-language CyberOps narrative detailing failure count, source IP, target username (noting `invalid user` context when applicable), time span, supporting line numbers, configured teaching baseline (`threshold` / `window_minutes`), and guidance that the alert is an indicator requiring analyst review rather than proof of compromise.
  - `detect_threshold_breaches(events: Iterable[ParsedSSHEvent], config: DetectionConfig | None = None) -> list[Alert]`: Validates `DetectionConfig` (defaulting to `5 failures / 5 minutes`), evaluates every `(source_ip, username)` group, sorts incidents deterministically by `(first_seen, last_seen, source_ip, username, first_line_number)`, assigns sequential IDs (`BF-0001`, `BF-0002`, ...), and attaches immutable `evidence_events` preserving verbatim `raw_line` and `line_number`.
- **Incident Aggregation & Duplicate-Alert Prevention:**
  - When `len(window) >= config.failure_threshold`, if the newly breaching rolling window shares one or more events with the currently open incident for that `(source_ip, username)`, new events extend the existing incident rather than flooding analysts with redundant alerts on attempts `#6, #7, ...`. Once all events from an earlier incident have aged out without overlap, a subsequent burst opens a new distinct incident.
- **Actual Validation Results, False Positives & Limitations:**
  - Verified with `pytest -v` in `~/venv` (`52 passed in 1.66s` across `test_parser.py` and `test_threshold.py`), producing the exact baseline (`5 / 5m`) ground-truth counts across the four synthetic fixtures: `ssh_benign_only.log = 0`, `ssh_bruteforce_seq.log = 2` (lines `1–6` and `12–16`), `ssh_malformed_edge.log = 0`, and `ssh_mixed_realistic.log = 2` (lines `7–13` and `28–32`) (`4` total alerts).
  - *Possible False Positives & Limitations:* Legitimate users mistyping a forgotten password $\ge 5$ times, automated deployment scripts using a rotated credential, or multiple users behind a shared NAT gateway IP targeting a shared account can trigger `RULE-BF-01`. Conversely, distributed multi-IP botnets (1–2 attempts per IP) or low-and-slow guessing spaced beyond `window_minutes` evade single-pair rolling windows. Final validation remains subject to instructor dataset reconciliation.
- **Viva Q&A Prep (Student 2):**
  - *Q: Why use an inclusive rolling `deque` window with overlapping-window consolidation instead of fixed 5-minute clock buckets?*  
    *A:* Fixed clock buckets (`10:00–10:05`, `10:05–10:10`) split a 30-second burst straddling `10:05:00` into two sub-threshold halves (false negative), whereas a rolling `deque` evaluates `[T - 5m, T]` in $O(E)$ time after $O(E \log E)$ sorting and consolidates continuous bursts so analysts receive one clean alert containing all supporting log lines.

---

### Stage 4: Sequence Detection Engine (Completed — Student 3)
- **Implemented Functions & Signatures (`src/sequence_detector.py`):**
  - `group_events_by_actor(events: Iterable[ParsedSSHEvent]) -> dict[tuple[str, str], list[ParsedSSHEvent]]`: Copies all authentication events (`FAILURE` and `SUCCESS`), sorts chronologically by `(timestamp, line_number)` without mutating input lists (preserving exact file order for same-second events), and groups independently by `(source_ip, username)`.
  - `find_sequence_incidents(group_events: Sequence[ParsedSSHEvent], config: DetectionConfig) -> list[tuple[list[ParsedSSHEvent], ParsedSSHEvent]]`: Maintains an inclusive rolling `deque` (`[T - window_minutes, T]`) of preceding failures per `(source_ip, username)`. When an `AUTH_SUCCESS` arrives while `len(failure_window) >= config.failure_threshold`, records `(list(failure_window), success_event)`. Immediately clears `failure_window` on `AUTH_SUCCESS` so a completed login resets the failure streak and prevents duplicate `RULE-SEQ-02` alerts on subsequent normal logins/SCP sessions.
  - `build_sequence_explanation(source_ip, username, preceding_failures, success_event, config) -> str`: Generates a plain-language `HIGH`-priority CyberOps narrative citing preceding failure count, failed line numbers, culminating accepted login timestamp and line number, configured teaching parameters, and analyst triage guidance.
  - `detect_success_after_failures(events: Iterable[ParsedSSHEvent], config: DetectionConfig | None = None) -> list[Alert]`: Emits deterministically ordered `Alert` objects (`SEQ-0001`, `RULE-SEQ-02`, `severity="HIGH"`, `failure_count=len(preceding_failures)`, `evidence_events=[*preceding_failures, success_event]`).
  - `combine_alerts(threshold_alerts, sequence_alerts) -> list[Alert]`: Merges `BF-xxxx` (`MEDIUM`) and `SEQ-xxxx` (`HIGH`) alerts non-destructively without ID collisions or overwrites.
- **Distinction & Integration Between `RULE-BF-01` and `RULE-SEQ-02`:**
  - `RULE-BF-01` (`MEDIUM`, `BF-xxxx`) monitors `FAILURE`-only volume (unsuccessful password guessing attempts), whereas `RULE-SEQ-02` (`HIGH`, `SEQ-xxxx`) correlates a `SUCCESS` login immediately following $\ge$ `failure_threshold` in-window failures (authentication actually succeeded after repeated rejections). Both alerts coexist intentionally so analysts retain the failure-burst metric alongside the elevated post-failure login alert.
- **Actual Validation Results & Known Limitations:**
  - Verified with `pytest -v` in `~/venv` (`65 passed in 1.68s` across parser, threshold, and sequence suites), matching all four synthetic fixtures identically (`4` threshold + `2` sequence = `6` total alerts at `5 / 5m`, with `SEQ-0001` capturing lines `[12..17]` in `ssh_bruteforce_seq.log` and `[28..32, 34]` in `ssh_mixed_realistic.log`).
  - *Known Limitations & Pending Reconciliation:* Cannot distinguish credential compromise from an authorized user recovering a forgotten password without host/analyst context, and does not correlate across IP address changes (e.g., an attacker guessing from IP A and logging in from IP B). Subject to final instructor dataset reconciliation.
- **Viva Q&A Prep (Student 3):**
  - *Q: Why do you clear the failure window after a `SUCCESS` event, and why keep both `BF-0002` and `SEQ-0001`?*  
    *A:* Clearing `failure_window` after `SUCCESS` prevents a second routine SSH/SFTP tab opened 20 seconds later from re-triggering a duplicate alert on the already-consumed failure burst. Keeping both `BF-0002` (`MEDIUM`) and `SEQ-0001` (`HIGH`) preserves independent rule modularity while elevating analyst priority when login actually succeeds (`TC-04`).

---

### Stage 5: Innovation & Threshold Sensitivity Analysis (Completed — planned owner: Student 4)
- **Comparator Architecture & Implemented Functions (`src/comparator.py`):**
  - **Models:** `SensitivityProfile`, `DetectedIncident`, `GroundTruthIncident`, `IncidentEvaluationMetrics`, `ProfileComparisonResult`, and `SensitivityComparisonReport` (with `to_summary_rows()` producing flat dictionaries ready for Stage 6 Pandas tables and Plotly charts without coupling `src/comparator.py` to Streamlit or Plotly).
  - **`build_default_profiles(reference_year=2026) -> list[SensitivityProfile]`:** Constructs `Strict (3/5m)`, `Baseline (5/5m)`, and `Relaxed (8/5m)` profiles from `src.config.DEFAULT_SENSITIVITY_PROFILES`.
  - **`consolidate_alerts_into_incidents(alerts: Sequence[Alert]) -> list[DetectedIncident]`:** Separates raw **alert volume** from **unique security incidents**. Because a post-failure login triggers both `RULE-BF-01` (on the failures) and `RULE-SEQ-02` (on the failures + accepted login), alerts sharing `(source_ip, username)` and at least one supporting `line_number` consolidate into one `DetectedIncident` (e.g., `3` total alerts on `ssh_bruteforce_seq.log` at `5/5m` represent `2` unique incidents).
  - **`evaluate_against_ground_truth(detected_incidents, ground_truth) -> IncidentEvaluationMetrics`:** Evaluates `DetectedIncident` items 1-to-1 against independently annotated `GroundTruthIncident` records matching `(source_ip, username)` and overlapping `evidence_line_numbers`. Calculates `TP`, `FP`, `FN`, `Precision`, `Recall`, and `F1 Score`, returning `None` (`"N/A"` in `to_display_dict()`) whenever `ground_truth is None` or a ratio's denominator is zero (`TP + FP == 0`, `TP + FN == 0`, or `Precision + Recall == 0`).
  - **`compare_configurations(events, profiles=None, ground_truth=None) -> SensitivityComparisonReport`:** Snapshots input events into an immutable tuple, invokes `detect_threshold_breaches()` and `detect_success_after_failures()` identically across all profiles, preserves supporting line references, and builds dataset-scoped CyberOps interpretations (`build_comparison_interpretation`).
- **Ground-Truth Methodology & Known Evaluation Limitations:**
  - *Non-Circular Evaluation Rule:* Ground truth is **never** inferred from the baseline detector's own output, and more alerts do not imply better performance (demonstrated on `ssh_benign_only.log`, where an aggressive `1/5m` profile flags `3` benign user typos as `FP = 3, Precision = 0.0000`).
  - Each run covers one source file because evidence line numbers restart in each file. Consolidation follows shared lines transitively for the same actor. The incident retains the union of line numbers and alert IDs. The original alerts retain the raw events.
  - Supply a complete list of independently annotated incidents for that file. Use an empty list for the explicitly benign fixture. Use `None` for the sequence, mixed and malformed fixtures. Their expected rule outputs and parser classifications do not establish the intent of every event.
  - Matching uses the largest set of one-to-one pairs with the same actor and at least one common evidence line. When two detections compete for a label, the evaluator can reassign an earlier pair. Label order therefore cannot change the counts. A one-line overlap is enough to qualify, so the scores do not measure how precisely the detector identified the incident boundaries.
  - TP counts matched pairs. FP counts unmatched detections. FN counts unmatched labels. Precision, TP/(TP+FP), measures the fraction of detected incidents that matched. Recall, TP/(TP+FN), measures the fraction of labelled incidents found. F1 is their harmonic mean, 2PR/(P+R). The implementation displays N/A for F1 when either input is undefined or both are zero.
- **Validation Results & Dashboard Integration:**
  - Verified with `~/venv/bin/python -m pytest -q` in `~/venv` (`75 passed in 1.95s`), reproducing `7 → 3 → 0` alerts (`6 → 2 → 0` unique incidents) on `ssh_bruteforce_seq.log` and `4 → 3 → 0` (`5` under `3/10m`) on `ssh_mixed_realistic.log` (`TC-09`).
  - Dashboard Tab 3 renders the comparison report as count and evaluation tables, a grouped bar chart and a file-specific interpretation.
- **Viva Q&A Prep (Student 4):**
  - *Q: Why distinguish Total Alerts from Unique Security Incidents, and why are Precision/Recall `N/A` on `ssh_mixed_realistic.log`?*
    *A:* One success-after-failures sequence emits both a `MEDIUM` failure-burst alert (`BF-0002`) and a `HIGH` post-failure login alert (`SEQ-0001`) sharing the same failed log lines—counting them as two separate incidents would double-count True Positives. And on `ssh_mixed_realistic.log`, treating Baseline `5/5m` alerts as ground truth would be circular reasoning, so `comparator.py` reports `N/A` unless independent incident labels are supplied (`TC-09`).

---

### Stage 6 — Streamlit dashboard and CSV export (Completed)

`main()` sets up the page and opens the four tabs for the last completed run. In `sidebar()`, the user selects a fixture or uploads UTF-8 text and sets the reference year, failure threshold and time window. **Analyze Logs** validates the settings and calls `parse_log_file()` for a fixture or `parse_log_lines()` for an upload. Unreadable input displays an error. Empty files and files containing only malformed lines retain their data-quality results.

`compare_profiles()` runs the existing comparator on the parsed events. It includes the selected configuration once, reusing a default profile when its settings match. The report contains both rules’ alerts, evidence, incidents and evaluation results. The parsed records and report live in the Streamlit session. Sidebar changes call `clear_analysis()` so an earlier run cannot appear under new settings. Table filters only change what is visible.

| Tab function | How to read the result |
|---|---|
| `overview()` | Compare successful and failed logins and counts by severity. The incident count combines same-actor alerts with overlapping evidence. |
| `alert_evidence()` | Select a severity and alert ID. Read the detector explanation and check the original numbered lines. A successful login following failures warrants investigation. |
| `sensitivity()` | Compare profiles on identical input. Classification counts require independent labels. Undefined ratios display N/A. Uploaded filenames never supply labels. |
| `log_explorer()` | Filter structured events by outcome and username. Malformed records keep their line number, original text and parser reason. Ignored lines contribute to a separate count. |

`export_alerts_csv()` takes the active profile’s alerts and returns UTF-8 bytes from an in-memory buffer. The standard CSV writer quotes delimiters, embedded quotes and line breaks. Each row carries identifiers, rule, severity, actor, time range, settings, explanation and original evidence line numbers. Formula-like cells receive a visible `Text: ` prefix in the export. Original evidence remains available in the dashboard. Files with zero alerts produce headers only. The download covers all active alerts regardless of the severity filter.

The theme and controls use native Streamlit settings. All detections are computed locally on the selected file. Final validation still requires the instructor’s log format and approved data.

---

### Stage 7 — Final testing and validation

The full suite passed 95 checks. Chrome processed each fixture independently and downloaded its alert summary. Original evidence matched the source text and every exported field matched its active alert. The mixed fixture illustrates why three alerts can represent two incidents. See the [per-file results](evidence/test_results/end_to_end.md), [academic requirements and limits](evidence/test_results/traceability.md) and [six screenshot captions](REPORT_HANDOVER.md#reproduction-and-evidence-selection).

---

### Stage 8 & Stage 9: Technical Report & Live Demonstration (Planned)
- **Report Integrity (`Stage 8`):** Document only the actual implemented `SSH Sentinel` codebase, real dashboard screenshots, actual `pytest` results, and honest CyberOps limitations in the official 16-section report structure:
  - *Distributed Multi-IP Evasion:* Botnets spreading 1 attempt per IP across hundreds of IPs stay below per-`(source_ip, username)` thresholds.
  - *Low-and-Slow Guessing:* Attempts spaced wider than `window_minutes` evade short rolling windows.
  - *Shared NAT Gateways:* Multiple legitimate users behind one campus/corporate NAT IP mistyping passwords can resemble single-IP failure activity.
  - *Syslog Metadata Limits:* Missing years/timezones in traditional `auth.log` files and local disk tampering risks if logs are not forwarded to a central collector.
- **Live Demonstration (`Stage 9`):** Operate `SSH Sentinel` offline using approved logs only, with every team member explaining and answering questions on their assigned module.
