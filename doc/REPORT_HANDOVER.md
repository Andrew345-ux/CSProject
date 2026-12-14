# SSH Sentinel — evidence handover for report and video-guide authors

Use this file to prepare the future 15–20 page technical report and the separate 10–12 page explanation and video guide. Stage 7 evidence covers the provisional synthetic dataset. Use the links below to distinguish measurements, fixture expectations and future work.

## Purpose and academic scope

SSH Sentinel is the Year Two CyberOps P6 project at the University of East London / European Universities in Egypt. It reads previously recorded local Linux authentication logs. An analyst can identify repeated failures and a subsequent successful login, change the teaching threshold, inspect the original lines and download a CSV. Each alert calls for investigation. Legitimate password mistakes can produce the same pattern.

P6 is a beginner project with a team size of 3–5 in the brief. Pages 20–21 require parsing supplied logs, extracting timestamp/IP/username/result, counting failures per source and username in a configurable window, detecting both alert patterns, showing original evidence and exporting CSV. The six mandatory tests and the status of each deliverable are in [requirements traceability](evidence/test_results/traceability.md). The optional threshold-comparison extension is implemented. The brief also requires runnable software, a documented input format, test evidence, a report and demonstration using supplied logs. Team members must explain work they actually performed.

The rubric weights working software at 25%, innovation and contribution at 15%, CyberOps logic and understanding at 30%, testing at 10%, technical documentation at 15% and demonstration at 5%. These weights are assessment criteria. The project has no verified grade or instructor approval.

## Repository map

Paths below describe the project files. Git internals and generated caches are omitted.

| Path | Purpose |
|---|---|
| UEL_EUE_CyberOps_Student_Project.pdf and UEL_EUE_CyberOps_Student_Project (1).md | Original university brief and its Markdown copy. P6 is on pages 20–21 and the report structure and assessment are on pages 32–33. |
| README.md, requirements.txt | Startup, student workflow, roadmap and four pinned Python dependencies. |
| .streamlit/config.toml, .gitignore | Dark native theme, usage-statistics setting and generated-file exclusions. |
| app.py | Streamlit entry point, inputs, session state, four tab renderers and download button. |
| src/__init__.py, tests/__init__.py | Package markers for the implementation and tests. |
| src/models.py, src/config.py | Shared event, issue, summary, configuration and alert records. Paths, teaching defaults and validators. |
| src/parser.py | Local text ingestion, classification, timestamp normalization and source-line retention. |
| src/threshold_detector.py, src/sequence_detector.py | Per-actor failure bursts, success-after-failures detection, explanations and deterministic alert combination. |
| src/comparator.py, src/exporter.py | Profile comparisons, incident consolidation, optional label evaluation and downloadable CSV bytes. |
| tests/test_parser.py, tests/test_threshold.py, tests/test_sequence.py | Environment/configuration, parser and two detector suites. |
| tests/test_comparator.py, tests/test_exporter.py, tests/test_dashboard.py | Comparison and metric tests, CSV round-trip tests and Streamlit interaction tests. |
| data/DATA_DICTIONARY.md, data/synthetic/EXPECTED_RESULTS.md | Provisional format, provenance and precomputed line-level fixture expectations. The latter is a Stage 1 specification. |
| data/synthetic/ssh_benign_only.log | Routine activity and isolated typing mistakes. |
| data/synthetic/ssh_bruteforce_seq.log | Repeated failures, spaced failures, a successful login sequence and actor isolation. |
| data/synthetic/ssh_malformed_edge.log | Invalid dates, addresses, truncated records and ignored noise. |
| data/synthetic/ssh_mixed_realistic.log | Combined normal activity, failure bursts, malformed lines and a success after failures. |
| data/approved_samples/.gitkeep, data/synthetic/.gitkeep, exports/.gitkeep | Directory placeholders. Approved samples await delivery. The dashboard creates its CSV in memory. |
| doc/plan.md, doc/steps.md | Original proposal and current stage roadmap. Planned student roles describe allocations only. |
| doc/explanation.md, doc/TEST_PLAN.md | Technical explanation, test definitions and measured results by stage. |
| doc/REPORT_HANDOVER.md | This guide to source material. |
| doc/evidence/test_results/ | pytest.txt contains the full run, end_to_end.md contains expected and actual results, traceability.md maps requirements and mandatory scenarios to evidence and limitations. |
| doc/evidence/screenshots/ | Six original PNGs from the Stage 7 local desktop run, listed below. |

## Workflow and function reference

One file is one analysis unit. Physical line numbers restart at 1 in each file. Compare configurations on the same parsed events before choosing the active profile for the dashboard.

| Module and callable | Input | Output or effect |
|---|---|---|
| config.create_detection_config | Failure threshold, window minutes, reference year | Validated DetectionConfig. Positive integers for threshold and window, year 1970–9999. |
| parser.parse_log_file / parse_log_lines | Local path or iterable of text lines, reference year | ParseResult with events, issues and a ParseSummary. |
| parser.parse_log_line | Text, 1-based line number, reference year | A ParsedSSHEvent, a ParseIssue or an ignored result, represented by an event/issue pair. |
| parser.normalize_syslog_timestamp | Month, day, time and reference year | A local datetime. The parser validates the source address and TCP port before recording the event. |
| threshold_detector.group_failed_events / find_threshold_breach_incidents | Events, then one sorted actor group and settings | Failures grouped by (IP, username), then distinct lists of evidence for breached windows. |
| threshold_detector.detect_threshold_breaches | Events and settings | MEDIUM Alert records with BF identifiers, times, explanations and evidence. |
| sequence_detector.group_events_by_actor / find_sequence_incidents | Events, then one sorted actor group and settings | Actor groups, then qualifying pairs of preceding failures and the successful event. |
| sequence_detector.detect_success_after_failures / combine_alerts | Events and settings, then the two alert collections | HIGH alerts with SEQ identifiers, then one ordered alert list retaining both rules. |
| comparator.build_default_profiles / compare_configurations | Reference year, then events, profiles and optional ground truth | Named SensitivityProfile values and a SensitivityComparisonReport containing one ProfileComparisonResult per profile. |
| comparator.consolidate_alerts_into_incidents | Alerts from one profile | DetectedIncident records with connected evidence for the same source IP and username. |
| comparator.evaluate_against_ground_truth | Detected incidents and optional GroundTruthIncident labels | IncidentEvaluationMetrics with counts, ratios and availability. |
| app.sidebar / compare_profiles | Selected fixture or upload, settings and trusted fixture context | Parses on Analyze Logs and stores the run. Includes the selected configuration once alongside the default profiles. |
| app.main / clear_analysis | Current Streamlit session and widget changes | Render the most recent completed run and discard it when the source or detection settings change. |
| app.overview / alert_evidence | Parse summary and active profile, or active profile alone | Counts, charts, severity filter, alert details, source lines and the download. |
| app.sensitivity / log_explorer | Comparison report or parse result | Per-profile counts and scores, or filterable events and malformed records. |
| exporter.export_alerts_csv | Iterable of Alert records | UTF-8 bytes with one header row and one row per alert. |

## Code excerpts to explain

These short excerpts come from the Stage 7 working tree. Line references refer to that version.

**Preserving evidence.** The parser keeps the source text and location alongside normalized fields. Removing the record terminator allows the viewer to display the original line without adding a blank line. [src/parser.py, lines 299–307](../src/parser.py#L299)

```python
    event = ParsedSSHEvent(
        line_number=line_number,
        raw_line=preserved_line,
        timestamp=timestamp,
        source_ip=source_ip,
        username=auth_match.group("username"),
        result=result,
        is_invalid_user=is_invalid_user,
    )
```

**Repeated failures.** A deque holds the current actor’s failures. The oldest event leaves only when its age exceeds the window. Exactly 300 seconds is still inside a five-minute window. The next part of the function merges overlapping breached windows. [src/threshold_detector.py, lines 107–113](../src/threshold_detector.py#L107)

```python
    for event in group_failures:
        while window and (event.timestamp - window[0].timestamp) > window_delta:
            window.popleft()

        window.append(event)

        if len(window) >= config.failure_threshold:
```

**A successful login closes the failure streak.** For each actor, events are ordered by timestamp and then line number. When the successful event arrives, expired failures have already been removed. Clearing the deque prevents a second success from reusing the same failures. [src/sequence_detector.py, lines 114–119](../src/sequence_detector.py#L114)

```python
        if event.result == AUTH_FAILURE:
            failure_window.append(event)
        elif event.result == AUTH_SUCCESS:
            if len(failure_window) >= config.failure_threshold:
                qualifying_sequences.append((list(failure_window), event))
            failure_window.clear()
```

**Comparing profiles.** Each rule sees the same snapshot under each profile. Both alerts can be reviewed while overlapping evidence can count toward one incident. [src/comparator.py, lines 548–553](../src/comparator.py#L548)

```python
    for profile in normalized_profiles:
        threshold_alerts = detect_threshold_breaches(event_snapshot, profile.config)
        sequence_alerts = detect_success_after_failures(event_snapshot, profile.config)
        combined = combine_alerts(threshold_alerts, sequence_alerts)
        incidents = consolidate_alerts_into_incidents(combined)
        metrics = evaluate_against_ground_truth(incidents, ground_truth)
```

## Input, interpretation and outputs

The four fixtures are manually authored fictional text with role-based accounts and documentation-range IP addresses. The format resembles Linux OpenSSH messages in RFC 3164 syslog. Supported outcomes are failed password and accepted password/publickey. The parser records the attempted username after an invalid-user prefix. It separates recognized session or daemon noise from damaged or unsupported records. Inspect [the data dictionary](../data/DATA_DICTIONARY.md) for syntax and classification details.

RULE-BF-01 counts failures from the same IP to the same user. RULE-SEQ-02 raises higher-priority review when enough in-window failures precede a successful login for that actor. At baseline on the mixed file, lines 28–32 support a threshold alert. Those five failures and line 34 support a sequence alert. Malformed line 33 remains visible separately. Both alerts refer to one detected incident.

Strict, Baseline and Relaxed use 3, 5 and 8 failures respectively within 5 minutes. The mixed file produced 4, 3 and 0 alerts, representing 3, 2 and 0 incidents. An incident match requires the same actor and at least one common evidence line. Maximum one-to-one matching prevents either side from being counted twice. Unmatched detections are FP and unmatched labels are FN. Precision is TP/(TP+FP), recall is TP/(TP+FN), and F1 is 2PR/(P+R). Undefined ratios display N/A under the implemented convention. The separate labelled unit-test scenario gives baseline TP=2, FP=0, FN=1, precision 1, recall 2/3 and F1 0.8. These scores apply only to that test. Uploads have no labels and only the bundled benign fixture supplies a known empty label set.

The CSV contains alert ID, rule ID and name, severity, IP, username, failure count, timestamps, threshold, window, explanation and ordered evidence references. The standard CSV writer handles quoting and line breaks. Formula-like text fields receive a visible text prefix. Download covers the complete active profile even with a severity filter. Empty analyses yield headers only.

## Reproduction and evidence selection

Use the existing Python 3.14.0 environment. The project pins Streamlit 1.68.0, Pandas 3.1.2, Plotly 7.2.0 and pytest 9.2.0. The existing environment already contains all four packages. For a separately authorized fresh installation, the dependency command is `python -m pip install -r requirements.txt`. Stage 7 used the existing installation.

```bash
cd ~/Desktop/CyberDevOps
source ~/venv/bin/activate
python -m compileall -q -f app.py src tests
python -m pytest -v
python -m streamlit run app.py --server.address=127.0.0.1
```

Select a fixture and **Analyze Logs**. Use the mixed file for an overview, a HIGH alert and a profile comparison. Use the malformed-edge file to show why records were rejected. These are source materials for preparing the future guide. The academic demonstration still requires the instructor-supplied sample.

The new verbose run passed **95 tests in 6.22 seconds**. All four browser downloads agreed with a direct analysis of the same source. Across 97 lines there were 71 valid, 10 malformed and 16 ignored. The 15 successes and 56 failures included 18 invalid-user failures. Four threshold alerts and two sequence alerts represented four incidents. [Complete test output](evidence/test_results/pytest.txt) · [Per-file results](evidence/test_results/end_to_end.md) · [Requirements and limitations](evidence/test_results/traceability.md)

| Screenshot | Suggested caption |
|---|---|
| [01_overview.png](evidence/screenshots/01_overview.png) | Mixed file, baseline settings. Six logins succeeded, 23 failed, and three alerts represented two incidents. |
| [02_security_alerts.png](evidence/screenshots/02_security_alerts.png) | Mixed file. Two MEDIUM alerts and one HIGH alert appear in the evidence table. |
| [03_alert_evidence.png](evidence/screenshots/03_alert_evidence.png) | HIGH severity filter. SEQ-0001 links the five failures to the accepted login on line 34. |
| [04_sensitivity_analysis.png](evidence/screenshots/04_sensitivity_analysis.png) | Identical mixed-file events produce different alert and incident counts under the three profiles. |
| [05_log_explorer.png](evidence/screenshots/05_log_explorer.png) | Mixed file. Structured records retain timestamp, actor, outcome, invalid-user status and line number. |
| [06_malformed_records.png](evidence/screenshots/06_malformed_records.png) | Malformed-edge file. Three valid records, seven malformed records and five ignored lines. |

## Official technical report order

Use these 16 headings in the order given by section 5 of the brief.

1. Cover page, project title, course, team members and submission date.
2. Abstract and project concept.
3. Problem statement, objectives, scope and limitations.
4. Relevant CyberOps concepts.
5. Functional and non-functional requirements.
6. System architecture and workflow diagram.
7. Input data description and data dictionary.
8. Development environment, tools and libraries.
9. Application design: modules, functions and database if applicable.
10. Implementation: code excerpts, algorithms and detection rules.
11. Installation, configuration and user guide.
12. Actual application screenshots and explanation.
13. Testing plan, test cases, expected and actual results.
14. Results: false positives, missed detections and limitations.
15. Individual contribution statement.
16. Conclusion, future improvements and references.

For sections 5 and 13, use the Stage 7 traceability and expected-versus-actual tables. For sections 9 and 10, select short source excerpts students can explain. For section 12, use the saved PNGs and identify the provisional dataset and settings. For section 14, distinguish labelled tests from rule-count comparisons. The students must supply verified names, contributions, submission details and any later instructor-data evidence. Yearless timestamps assume one calendar year and time zone. The provisional grammar, desktop-only verification and lack of broader incident labels limit conclusions.
