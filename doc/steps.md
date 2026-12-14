# Development Roadmap & Execution Steps: SSH Sentinel (P6)

**Project:** P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)  
**Interface:** Offline Four-Tab Streamlit Dashboard (`Python 3.14.0`, `~/venv`)  
**Mandatory Delivery Sequence:** **Build Core & Dashboard Code → Execute Automated & Manual Tests → Write 16-Section Technical Report → Deliver Live Demonstration**

> Related documentation in `doc/`:
> - [plan.md](./plan.md) — Master project plan, architecture, rubric mapping, and team roles.
> - [explanation.md](./explanation.md) — Detailed technical and CyberOps explanation of every stage and runtime state.
> - [TEST_PLAN.md](./TEST_PLAN.md) — Stage 0 smoke test result and planned test matrix (`TC-00` – `TC-10`).

---

## Roadmap Overview (`Stage 0` – `Stage 9`)

```mermaid
flowchart LR
    S0["Stage 0: Setup & Scaffolding (Done)"] --> S01["Stage 0.1: Doc Alignment (Done)"]
    S01 --> S1["Stage 1: Provisional Data & Format (Done*)"]
    S1 --> S2["Stage 2: Data Models & Log Parser (Done)"]
    S2 --> S3["Stage 3: Threshold Detection Engine (Done)"]
    S3 --> S4["Stage 4: Sequence Detection Engine (Done)"]
    S4 --> S5["Stage 5: Threshold Sensitivity Analysis (Done)"]
    S5 --> S6["Stage 6: Streamlit Dashboard & CSV Export (Done)"]
    S6 --> S7["Stage 7: Testing & Validation (provisional checks complete)"]
    S7 --> S8["Stage 8: Technical Report"]
    S8 --> S9["Stage 9: Live Demonstration"]
```

---

## Stage 0: Environment Setup & Project Scaffolding — Completed
**Goal:** Prepare a clean, modular repository layout and validate Python `3.14.0` package compatibility in the existing `~/venv` virtual environment without implementing detection logic prematurely.

- [x] **Step 0.1:** Verify existing Git repository and Python `3.14.0` virtual environment (`~/venv`).
- [x] **Step 0.2:** Create modular directory structure (`src/`, `data/approved_samples/`, `data/synthetic/`, `tests/`, `exports/`, `.streamlit/`, `doc/`).
- [x] **Step 0.3:** Install and validate `streamlit`, `pandas`, `plotly`, and `pytest` in `~/venv`.
- [x] **Step 0.4:** Configure `.gitignore` and `.streamlit/config.toml` (`gatherUsageStats = false`), create minimal verification `app.py`, add module docstrings/TODOs, and pass the genuine Stage 0 `pytest` smoke test (`TC-00`) and local headless Streamlit health check.

**Exit Status:** **Completed.**

---

## Stage 0.1: Project Documentation Alignment — Completed
**Goal:** Unify all planning, roadmap, explanation, test-plan, dependency, and README files around the final `SSH Sentinel` offline Streamlit dashboard architecture before Stage 1 begins.

- [x] **Step 0.1.1:** Pin validated Stage 0 dependency versions in `requirements.txt` (`streamlit==1.68.0`, `pandas==3.1.2`, `plotly==7.2.0`, `pytest==9.2.0`).
- [x] **Step 0.1.2:** Align `doc/plan.md`, `doc/steps.md` (preserved roadmap filename), `doc/explanation.md`, `doc/TEST_PLAN.md`, and `README.md` with the four-tab Streamlit dashboard and Threshold Sensitivity Analysis scope.
- [x] **Step 0.1.3:** Remove all deprecated architectural references, retired feature mentions, and old module names while clearly distinguishing implemented Stage 0 scaffolding from planned Stages 1–9 work.

**Exit Status:** **Completed.**

---

## Stage 1: Approved Log Format Inspection & Synthetic Dataset Preparation — Provisional Completed (Pending Instructor Dataset)
**Goal:** Define the provisional Linux OpenSSH authentication log specification in `data/DATA_DICTIONARY.md`, prepare deterministic offline synthetic fixtures in `data/synthetic/`, and document independent ground-truth expectations in `data/synthetic/EXPECTED_RESULTS.md` while awaiting the official instructor-supplied sample.

- [ ] **Step 1.1 (Pending Instructor Delivery):** Place the official instructor-approved Linux SSH authentication log sample(s) into `data/approved_samples/` once supplied and verify compatibility against the provisional format (`data/approved_samples/` remains untouched until provided).
- [x] **Step 1.2 (Provisional):** Define provisional RFC 3164 Linux `sshd` authentication patterns (failed valid-user logins, failed `invalid user` logins, and accepted `password`/`publickey` logins).
- [x] **Step 1.3 (Provisional):** Complete `data/DATA_DICTIONARY.md` documenting dataset provenance, provisional log grammar, required fields (`timestamp`, `source_ip`, `username`, `result`), supporting fields (`line_number`, `raw_line`, `is_invalid_user`), missing-year assumptions, malformed vs. ignored classifications, format limitations, and the pending instructor approval notice.
- [x] **Step 1.4 (Provisional):** Create four deterministic offline synthetic `.log` fixtures in `data/synthetic/` using fictional accounts and RFC 5737 documentation-reserved IPv4 addresses only:
  - `ssh_benign_only.log` (`12` lines: `9` valid, `0` malformed, `3` ignored).
  - `ssh_bruteforce_seq.log` (`30` lines: `30` valid, `0` malformed, `0` ignored).
  - `ssh_malformed_edge.log` (`15` lines: `3` valid, `7` malformed, `5` ignored).
  - `ssh_mixed_realistic.log` (`40` lines: `29` valid, `3` malformed, `8` ignored).
- [x] **Step 1.5 (Provisional):** Document independent ground-truth record counts, line references, and expected detection outcomes in `data/synthetic/EXPECTED_RESULTS.md` and link them to `TC-01`–`TC-10` in `doc/TEST_PLAN.md` (keeping all functional tests marked `NOT TESTED` / `TODO`).

**Exit Status:** **Provisional Completed — Ready for Stage 2 development preparation; final format reconciliation pending instructor dataset.**

---

## Stage 2: Data Models & Log Parser — Completed
**Goal:** Implement typed shared data structures, centralized teaching configuration defaults, and safe regex log parsing with timestamp normalization and malformed-line isolation.

- [x] **Step 2.1:** Implement shared frozen dataclasses in `src/models.py` (`ParsedSSHEvent`, `ParseIssue`, `ParseSummary`, `ParseResult`, `DetectionConfig`, and `Alert`).
- [x] **Step 2.2:** Implement centralized paths, baseline teaching defaults (`reference_year = 2026`, `failure_threshold = 5`, `window_minutes = 5`), and configuration validators (`validate_reference_year`, `validate_positive_int`, `create_detection_config`) in `src/config.py`.
- [x] **Step 2.3:** Implement `src/parser.py` using Python standard-library modules (`re`, `datetime`, `ipaddress`, `pathlib`, `collections.abc`) via `normalize_syslog_timestamp`, `validate_ip_address`, `validate_port`, `is_ignored_sshd_message`, `parse_log_line`, `parse_log_lines`, and `parse_log_file` to:
  - Parse provisional RFC 3164 SSH log lines and extract `timestamp`, `source_ip`, `username` (handling `invalid user`), and `result` (`FAILURE` / `SUCCESS`).
  - Preserve 1-based `line_number` and original `raw_line` verbatim on every record.
  - Normalize year-less timestamps using an explicit English month map and configurable `reference_year`.
  - Isolate corrupted or incomplete SSH authentication records into `ParseIssue` objects without crashing, while safely ignoring blank lines, non-`sshd` daemons, and routine `sshd` session notices.
- [x] **Step 2.4:** Implement 36 `pytest` unit and dataset-acceptance tests in `tests/test_parser.py` covering valid extraction, reference-year normalization, `invalid user` extraction (`TC-07`), malformed-line reporting (`TC-05`), file I/O errors, and all four synthetic fixtures (`97` lines: `71` valid, `10` malformed, `16` ignored).

**Exit Status:** **Completed (`36 passed in 1.74s` under Python `3.14.0` in `~/venv`).**

---

## Stage 3: Threshold Detection Engine — Completed
**Goal:** Group failed authentication attempts separately by `(source_ip, username)` and detect configurable rolling-window failure breaches with original raw log evidence.

- [x] **Step 3.1:** Filter `AUTH_FAILURE` records and sort `ParsedSSHEvent` objects chronologically by `(timestamp, line_number)` without mutating input lists (`group_failed_events`).
- [x] **Step 3.2:** Implement `src/threshold_detector.py` using `collections.deque` and `datetime.timedelta` (`find_threshold_breach_incidents`) to maintain separate inclusive rolling failure windows `[T - window_minutes, T]` per `(source_ip, username)` pair.
- [x] **Step 3.3:** Emit explainable threshold-breach `Alert` objects (`RULE-BF-01`, `MEDIUM` severity, deterministic `BF-0001` IDs) via `detect_threshold_breaches`, consolidating overlapping breaching windows to prevent duplicate alert flooding while keeping separated bursts distinct and attaching all original `evidence_events`.
- [x] **Step 3.4:** Generate plain-language CyberOps explanations (`build_threshold_explanation`) stating that default thresholds are configurable educational baselines and alerts are indicators requiring analyst review rather than proof of compromise.
- [x] **Step 3.5:** Implement 16 `pytest` unit and dataset-acceptance tests in `tests/test_threshold.py` covering `TC-01`, `TC-02`, `TC-03`, `TC-06`, `TC-08`, `invalid user` failures, `SUCCESS` filtering, `300s` vs. `301s` inclusive boundaries, unordered inputs, immutability, burst consolidation, and all four synthetic datasets (`0 + 2 + 0 + 2 = 4` alerts).

**Exit Status:** **Completed (`52 passed in 1.66s` total under Python `3.14.0` in `~/venv`).**

---

## Stage 4: Sequence Detection Engine — Completed
**Goal:** Detect successful SSH logins occurring after repeated failed login attempts within the configured rolling time window.

- [x] **Step 4.1:** Implement `src/sequence_detector.py` (`group_events_by_actor`, `find_sequence_incidents`) to sort all parsed events chronologically by `(timestamp, line_number)` without mutating caller lists, partition independently by `(source_ip, username)`, evaluate `AUTH_SUCCESS` events against preceding in-window `AUTH_FAILURE` attempts (`[T - window_minutes, T]`), and reset the active failure buffer upon login completion to prevent duplicate sequence alerts.
- [x] **Step 4.2:** Emit `HIGH` severity `Alert` objects (`RULE-SEQ-02`, deterministic `SEQ-0001` IDs) via `detect_success_after_failures` linking both the preceding failed lines and the culminating successful login line in `evidence_events`, plus `combine_alerts` to coexist cleanly with `RULE-BF-01` (`BF-xxxx`, `MEDIUM`) alerts without collisions or overwrites.
- [x] **Step 4.3:** Generate plain-language CyberOps explanations (`build_sequence_explanation`) explaining why post-failure login success requires urgent analyst verification while noting it remains an indicator rather than definitive proof of compromise.
- [x] **Step 4.4:** Implement 13 `pytest` unit, edge-case, and dual-engine integration tests in `tests/test_sequence.py` covering `TC-04`, standalone/below-threshold logins, failure-only bursts, IP/user isolation, `300s` vs. `301s` boundaries, streak reset, unordered immutability, and all four synthetic datasets (`4` threshold + `2` sequence = `6` total alerts).

**Exit Status:** **Completed (`65 passed in 1.68s` total under Python `3.14.0` in `~/venv`).**

---

## Stage 5: Innovation & Threshold Sensitivity Analysis — Completed
**Goal:** Implement the selected innovation enhancement comparing detection outcomes across multiple `(threshold, time_window)` configurations.

- [x] **Step 5.1:** Implement `src/comparator.py` (`SensitivityProfile`, `DetectedIncident`, `GroundTruthIncident`, `IncidentEvaluationMetrics`, `ProfileComparisonResult`, `SensitivityComparisonReport`, `build_default_profiles`, `compare_configurations`) executing `detect_threshold_breaches` and `detect_success_after_failures` across multiple `(failure_threshold, window_minutes)` profiles on identical immutable event snapshots.
- [x] **Step 5.2:** Distinguish raw alert volume (`threshold_alert_count`, `sequence_alert_count`, `total_alert_count`) from consolidated unique security incidents (`consolidate_alerts_into_incidents`), compute non-circular incident-level `TP`, `FP`, `FN`, `Precision`, `Recall`, and `F1` metrics (`evaluate_against_ground_truth`) with explicit zero-denominator and unannotated `N/A` handling, preserve original evidence line numbers, and expose `to_summary_rows()` for Stage 6 dashboard tables/charts.
- [x] **Step 5.3:** Implement 10 `pytest` tests in `tests/test_comparator.py` (`TC-09`) verifying multi-profile progressions (`7 → 3 → 0` on `ssh_bruteforce_seq.log`; `4 → 3 → 0` and `5` under Wide Window on `ssh_mixed_realistic.log`), direct-detector consistency, independently labelled metric calculations, zero-denominator guards, immutability, and `N/A` ground-truth handling.

Handover verification covered all four fixtures independently, including direct detector output and raw evidence checks. Two additional regression cases cover alerts that bridge incident groups and label-order independence. TC-09 passed on provisional data. TC-10 was pending at the Stage 5 handover.

**Exit Status:** **Completed (`75 passed in 1.95s` total under Python `3.14.0` in `~/venv`).**

---

## Stage 6 — Streamlit Dashboard & CSV Export (Completed)

- [x] Serialize the existing Alert model in memory and test metadata, evidence line numbers, quoting, formula-like text and the header-only case.
- [x] Connect the four dashboard tabs to local file input, validated settings, parser results and a shared comparison report. Provide the CSV download alongside alert evidence.
- [x] Run the app on loopback, exercise the dashboard against the four provisional fixtures, download a CSV in Chrome and run the complete regression suite.

TC-10 passed. The full suite passed 95 checks. Detailed results appear in the [test plan](TEST_PLAN.md).

---

## Stage 7 — Final testing and validation (Provisional fixtures complete)

- [x] Reviewed the P6 brief, implementation, test coverage and requirements. Re-ran all 95 tests and checked the six mandatory scenarios independently.
- [x] Verified local startup, browser results, original evidence and CSV exports on all four fixtures. Captured all four tabs in six screenshots.
- [x] Recorded expected and actual results, code review findings and outstanding limitations. Prepared the report handover.
- [ ] Reconcile the approved format and repeat acceptance checks when the instructor dataset arrives.

No functional correction was needed in this stage. Stage 8 awaits explicit approval. [Test evidence](evidence/test_results/traceability.md) · [Handover](REPORT_HANDOVER.md)

---

## Stage 8: Technical Report — Planned
**Goal:** Author the official 16-section academic technical report documenting only what was actually built, tested, and measured.

- [ ] **Step 8.1:** Complete all **16 UEL/EUE Report Sections** (`Cover Page` through `Conclusion & References`), incorporating real architecture diagrams, `data/DATA_DICTIONARY.md`, actual code excerpts, real `SSH Sentinel` four-tab screenshots, `TC-00`–`TC-10` expected-vs-actual tables, Threshold Sensitivity Analysis findings, false-positive/missed-detection limitations, and signed individual contribution statements *(marking database design as Not Applicable)*.

**Planned Exit Check:** Technical report matches the running `SSH Sentinel` application 1-to-1 with zero unbuilt claims.

---

## Stage 9: Live Demonstration — Planned
**Goal:** Deliver a clear, ethical offline demonstration where every team member explains and defends their individual technical contribution.

- [ ] **Step 9.1:** Rehearse a 10–12 minute offline walkthrough launching `streamlit run app.py` in `~/venv` on approved logs only.
- [ ] **Step 9.2:** Demonstrate all four tabs, dynamic threshold adjustments, original raw log evidence lines, Threshold Sensitivity Analysis, malformed-line reporting, and CSV export.
- [ ] **Step 9.3:** Ensure each student explains the specific module/function they implemented and answers viva questions on its CyberOps logic, testing, and limitations (see [explanation.md](./explanation.md)).

**Planned Exit Check:** Team completes full demonstration rehearsal within time limit with clear individual code attribution.
