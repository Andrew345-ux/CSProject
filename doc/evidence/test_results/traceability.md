# Stage 7 requirements and acceptance

Verified on 14 December 2026 against P6 sections C, F–J in both copies of the university brief. **Pass** below applies to the provisional fixtures. The instructor-supplied format and final demonstration have a separate pending status.

| Requirement | Module | Relevant function | Verification evidence | Status | Scope or limit |
|---|---|---|---|---|---|
| Read local text logs and the documented provisional format | app, parser | sidebar, parse_log_file, parse_log_lines | Four browser runs, valid upload, missing input, invalid UTF-8 and empty-file tests | Pass | UTF-8 uploads, one file per run |
| Parse instructor-supplied format | parser | parse_log_line | Approved samples directory contains only a placeholder | Pending | Exact format unavailable |
| Normalize a yearless timestamp | parser | normalize_syslog_timestamp | Space-padded day, leap-year and 2024 upload tests | Pass | One reference year and host-local time per file |
| Extract source IP, target account and authentication result | parser | parse_log_line, validate_ip_address | Successful password/public-key, failed password and invalid IP cases | Pass | Supported OpenSSH message patterns only |
| Retain invalid-user context | parser | parse_log_line | TC-07 and 18 invalid-user failures across four files | Pass | Flag describes the log message |
| Report malformed and ignored records separately | parser, app | parse_log_lines, log_explorer | TC-05, all four fixture totals, screenshot 06 | Pass | Ignored lines counted, malformed lines retained |
| Validate threshold, window and year | config, models, app | create_detection_config, DetectionConfig.__post_init__, sidebar | Invalid settings rejected, widget bounds and custom profile tested | Pass | Teaching defaults of 5 failures and 5 minutes |
| Count failures per IP and username in rolling windows | threshold_detector | group_failed_events, find_threshold_breach_incidents | TC-01–03, TC-06, TC-08, inclusive 300 s versus expired 301 s | Pass | Related bursts can share evidence |
| Flag success following repeated failures at higher priority | sequence_detector | find_sequence_incidents, detect_success_after_failures | TC-04, reset and equal-timestamp ordering tests | Pass | Same source and username |
| Explain alerts and display original supporting lines | detectors, app | build_threshold_explanation, build_sequence_explanation, alert_evidence | Source-text comparisons on all profiles, screenshots 02–03 | Pass | Line numbers are local to the selected file |
| Compare thresholds and discuss trade-offs | comparator, app | compare_configurations, consolidate_alerts_into_incidents, evaluate_against_ground_truth, sensitivity | TC-09, independent labelled case, missing-label tests, screenshot 04 | Pass | Outcome counts alone cannot establish intent |
| Operate four dashboard tabs with a selected source and settings | app | main, sidebar, clear_analysis, overview, alert_evidence, sensitivity, log_explorer | Chrome and AppTest, including stale-result clearing | Pass | Desktop Chrome exercised |
| Export a CSV summary | exporter, app | export_alerts_csv, alert_evidence | TC-10 and field comparison of four browser downloads | Pass | All alerts for one run, including when view is filtered |
| Runnable detector, documented parser and test evidence | app, parser, project docs | main, parse_log_line | Local startup, data dictionary, screenshots and full pytest transcript | Pass | Development environment and synthetic input |
| Formal technical report and individual accountability | Future academic work | — | Report outline and evidence available | Pending | Student contributions require genuine attribution |
| Live demonstration using supplied logs | Future academic work | — | Local fixture run completed | Pending | Requires supplied logs and student demonstration |

## Mandatory scenario observations

The checks below use individual slices of the sequence fixture, except TC-05. Each slice was passed independently to the detectors with the baseline configuration. These checks supplement the corresponding named tests in [the verbose transcript](pytest.txt).

| Case | Input and expected outcome | Observed outcome | Status |
|---|---|---|---|
| TC-01, one failure | Line 1 alone, below threshold | Zero alerts | Pass |
| TC-02, repeated failures | Lines 1–6, threshold breached | One MEDIUM alert with evidence lines 1–6 | Pass |
| TC-03, outside the window | Lines 7–11, separated failures | Zero alerts at 5 in 5 minutes | Pass |
| TC-04, successful login after failures | Lines 12–17, higher-priority review | MEDIUM on 12–16 and HIGH on 12–17, including the accepted login | Pass |
| TC-05, malformed lines | Malformed-edge file, seven issues | Lines 2, 3, 5, 7, 10, 12 and 14 reported. Three events valid and five lines ignored | Pass |
| TC-06, two source IPs | Lines 18–23, three failures per IP | Zero at threshold 5. At 3, separate alerts for 198.51.100.31 and 198.51.100.32 targeting db_maint | Pass |

The additional cases passed in the same suite. TC-00 imported all modules and required packages. TC-07 retained usernames and invalid-user flags. TC-08 kept two usernames separate on one IP (lines 24–29). TC-09 produced 7/3/0 alerts on the sequence file and 4/3/0 on the mixed file for Strict/Baseline/Relaxed. TC-10 matched alert metadata, explanation and evidence in CSV, including header-only output.

## Review and limits

The six test modules cover configuration and model construction, parser behavior, each rule, boundary ordering, consolidation, label matching, CSV and widget state. The UI obtains counts and alerts from backend results. The four pinned packages served their documented purposes. An AST import-name check found no unused explicit imports in the application, source modules or tests. No functional correction or additional regression case was needed for the exercised scope. This is a behavioral review, without a measured line-coverage percentage.

Auth logs alone cannot establish compromise. Shared addresses, legitimate retries and activity below a configured threshold affect interpretation. Only the benign-only fixture has complete semantic labels among the four files. Unsupported classification metrics remain N/A. Very large files, mobile layouts and other browsers lack acceptance evidence. The instructor dataset, final report, attributable student contributions and live assessment remain outstanding.
