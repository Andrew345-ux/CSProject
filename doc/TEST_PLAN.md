# Test Plan — SSH Sentinel (Project P6)

**Project:** P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)  
**Application Type:** Offline Four-Tab Streamlit Dashboard  
**Test Framework & Environment:** `pytest==9.2.0` on Python `3.14.0` (`~/venv`)  
**Current phase** — Stage 7 completed on provisional synthetic data. Instructor-data acceptance remains pending.

> TC-00 through TC-10 passed on the development fixtures. The suite includes 36 parser and environment checks, 16 threshold checks, 13 sequence checks, 10 comparator checks, 12 CSV checks and 8 dashboard checks.
> - Prepared test fixtures in `data/synthetic/` use a **provisional RFC 3164 OpenSSH log format** ([DATA_DICTIONARY.md](../data/DATA_DICTIONARY.md)) and expected parser and rule outputs ([EXPECTED_RESULTS.md](../data/synthetic/EXPECTED_RESULTS.md)). Both must be verified against the instructor-provided dataset once supplied in `data/approved_samples/`.

---

## 1. Test Execution Environment & Commands

```bash
~/venv/bin/python -m compileall -q -f app.py src tests
~/venv/bin/python -m pytest -q tests/test_exporter.py
~/venv/bin/python -m pytest -q tests/test_dashboard.py
~/venv/bin/python -m pytest -q
```

---

## 2. Prepared Provisional Synthetic Test Fixtures (`Stage 1`)

| Fixture File | Total Lines | Expected Valid | Expected Malformed | Expected Ignored | Primary Test Scenarios |
|---|---:|---:|---:|---:|---|
| `data/synthetic/ssh_benign_only.log` | 12 | 9 | 0 | 3 | `TC-01`, `TC-07` |
| `data/synthetic/ssh_bruteforce_seq.log` | 30 | 30 | 0 | 0 | `TC-02`, `TC-03`, `TC-04`, `TC-06`, `TC-07`, `TC-08`, `TC-09`, `TC-10` |
| `data/synthetic/ssh_malformed_edge.log` | 15 | 3 | 7 | 5 | `TC-05` |
| `data/synthetic/ssh_mixed_realistic.log` | 40 | 29 | 3 | 8 | `TC-01` – `TC-10` (combined realistic dataset) |

*(Note: `data/approved_samples/` remains unchanged awaiting the official instructor-supplied dataset.)*

---

## 3. Stage 0 Environment Verification (Executed)

| Test ID | Test Module | Scenario | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| **TC-00** | `tests/test_parser.py` | Environment & third-party dependency smoke test (`streamlit`, `pandas`, `plotly`, `pytest`) and scaffold imports (`app`, `src.*`) | All pinned third-party packages and local scaffold modules import cleanly without error under Python `3.14.0` (`~/venv`). | `1 passed` on Python `3.14.0` (`streamlit 1.68.0`, `pandas 3.1.2`, `plotly 7.2.0`, `pytest 9.2.0`) | `PASSED` |

---

## 4. Cybersecurity Validation Matrix

Baseline ground-truth assertions below assume `reference_year = 2026`, `failure_threshold = 5`, and `window_minutes = 5` (see [EXPECTED_RESULTS.md](../data/synthetic/EXPECTED_RESULTS.md) for line-level references):

| Test ID | Target Test Module | Category | Scenario | Synthetic Fixture & Line Reference | Expected Ground-Truth Result | Actual Result | Status |
|---|---|---|---|---|---|---|---|
| **TC-01** | `tests/test_threshold.py` | Normal / Benign | Single failed login | `ssh_benign_only.log` (Lines `4`, `7`, `9–10`); `ssh_mixed_realistic.log` (Lines `4`, `36`) | `0` threshold or sequence alerts triggered. | Verified via `pytest` (`test_single_failed_login_does_not_trigger_alert_tc01` & `ssh_benign_only.log` acceptance test): `0` threshold alerts triggered. | `PASSED` |
| **TC-02** | `tests/test_threshold.py` | Suspicious | Repeated failures within configured window | `ssh_bruteforce_seq.log` (Lines `1–6`, `12–16`); `ssh_mixed_realistic.log` (Lines `7–13`, `28–32`) | Triggers explainable Threshold Breach alerts (`2` alerts per file at `5 / 5m`) with exact supporting raw lines attached. | Verified via `pytest` (`test_repeated_failures_within_window_trigger_alert_tc02` & 4-dataset acceptance tests): `2` `RULE-BF-01` alerts on `ssh_bruteforce_seq.log` (`[1..6]`, `[12..16]`) and `2` on `ssh_mixed_realistic.log` (`[7..13]`, `[28..32]`) with verbatim `raw_line` evidence. | `PASSED` |
| **TC-03** | `tests/test_threshold.py` | Boundary / Edge | Failures outside configured window | `ssh_bruteforce_seq.log` (Lines `7–11`, `3m` spacing); `ssh_mixed_realistic.log` (Lines `23–27`, `4m` spacing) | Max `2` failures in any `5m` rolling window → `0` alerts triggered at `5 / 5m`. | Verified via `pytest` (`test_failures_outside_window_do_not_trigger_alert_tc03`, `test_exact_rolling_window_boundary_inclusive_300s_vs_301s`, & dataset checks): `0` alerts triggered outside the `5m` (`300s`) inclusive window. | `PASSED` |
| **TC-04** | `tests/test_sequence.py` | Suspicious (Sequence) | Successful authentication following repeated failures | `ssh_bruteforce_seq.log` (Lines `12–17`); `ssh_mixed_realistic.log` (Lines `28–32, 34`) | Triggers `1` Higher-Priority Sequence Alert per file linking all `5` failed lines + `1` accepted line (`6` supporting lines). | Verified via `pytest` (`test_qualifying_success_after_repeated_failures_triggers_high_alert_tc04` & 4-dataset coexistence tests): `1` `HIGH` `RULE-SEQ-02` alert (`SEQ-0001`) on `ssh_bruteforce_seq.log` (`[12..17]`) and `1` on `ssh_mixed_realistic.log` (`[28..32, 34]`) preserving all `5` failed lines + `1` accepted line verbatim alongside `4` `RULE-BF-01` alerts (`6` total). | `PASSED` |
| **TC-05** | `tests/test_parser.py` | Invalid / Malformed | Malformed log lines | `ssh_malformed_edge.log` (`7` malformed, `5` ignored, `3` valid); `ssh_mixed_realistic.log` (`3` malformed, `8` ignored, `29` valid) | Zero crashes; exact malformed line numbers reported as `ParseIssue` records; ignored lines skipped; valid lines parsed. | Verified via `pytest` (`test_malformed_records_isolated_without_crashing_tc05` & fixture acceptance checks): `0` crashes; exact malformed lines `[2, 3, 5, 7, 10, 12, 14]` and `[15, 16, 33]` isolated (`10/10` malformed, `16/16` ignored, `71/71` valid across `97` total lines). | `PASSED` |
| **TC-06** | `tests/test_threshold.py` | Grouping / Edge | Separate source IP grouping | `ssh_bruteforce_seq.log` (Lines `18–20` from `198.51.100.31` vs. Lines `21–23` from `198.51.100.32` for `db_maint`) | Grouped separately (`3` and `3`); `0` alerts at threshold `5`. | Verified via `pytest` (`test_separate_source_ip_grouping_tc06` & `ssh_bruteforce_seq.log` acceptance test): `.31` and `.32` remain isolated (`0` alerts at threshold `5`; `2` distinct alerts at threshold `3`). | `PASSED` |
| **TC-07** | `tests/test_parser.py` | Format / Edge | Invalid username extraction | `ssh_benign_only.log` (Line `7`); `ssh_bruteforce_seq.log` (Lines `1–6`, `27–29`); `ssh_mixed_realistic.log` (Lines `7–13`, `36`) | Extracts target username (`lab_opertor`, `legacy_admin`, `test_account`, `guest_temp`, `old_ftp`) with `is_invalid_user=True` and `result="FAILURE"`. | Verified via `pytest` (`test_invalid_username_extraction_tc07` & fixture acceptance checks): extracted exact attempted usernames across all `18` `invalid user` records with `is_invalid_user=True` and `result="FAILURE"`. | `PASSED` |
| **TC-08** | `tests/test_threshold.py` | Grouping / Edge | Separate username grouping | `ssh_bruteforce_seq.log` (Lines `24–26` `audit_reader` vs. Lines `27–29` `test_account` from `203.0.113.70`) | Grouped separately (`3` and `3`); `0` alerts at threshold `5`. | Verified via `pytest` (`test_separate_username_grouping_tc08` & `ssh_bruteforce_seq.log` acceptance test): `audit_reader` and `test_account` remain isolated (`0` alerts at threshold `5`; `2` distinct alerts at threshold `3`). | `PASSED` |
| **TC-09** | `tests/test_comparator.py` | Innovation | Threshold Sensitivity Analysis comparison | `ssh_bruteforce_seq.log` & `ssh_mixed_realistic.log` across `(3, 5m)`, `(5, 5m)`, `(8, 5m)` | Produces deterministic total alert progressions: `7 → 3 → 0` (`ssh_bruteforce_seq.log`) and `4 → 3 → 0` (`ssh_mixed_realistic.log`). | Verified via `pytest` (`test_comparator.py`, 10 tests): exact progressions `7 → 3 → 0` (`6 → 2 → 0` unique incidents) on `ssh_bruteforce_seq.log`, `4 → 3 → 0` (`5` under `3/10m`) on `ssh_mixed_realistic.log`, `FP=0` across default profiles on the benign-only fixture, exact `TP/FP/FN/Precision/Recall/F1` on independently labelled cases, and `N/A` on zero-denominator/unannotated inputs. | `PASSED` |
| **TC-10** | `tests/test_exporter.py` | Output Integrity | CSV export integrity | Alerts generated from `ssh_bruteforce_seq.log` or `ssh_mixed_realistic.log` (`3` total alerts at `5 / 5m`) | Exported CSV contains `3` rows matching alert metadata, plain-language explanations, and supporting line numbers identically. | Three mixed-fixture alerts round-tripped with matching metadata, explanation and evidence references. Browser download verified. | `PASSED` |

---

### Stage 5 handover evidence (14 December 2026)

The recovered suite passed 73 tests in 2.27 seconds. Two added regression tests initially failed. The first showed a bridging alert left two incident groups. The second showed that choosing the first eligible label yielded one match where two distinct pairs were possible. After correction, the comparator suite passed all 10 tests in 0.10 seconds and the full suite passed 75 in 1.95 seconds. Syntax compilation succeeded.

Each cell gives **raw alerts / consolidated incidents**. Profiles use a failure count and a window in minutes. Each file was parsed separately with reference year 2026.

| Fixture | Strict 3/5 | Baseline 5/5 | Relaxed 8/5 | Wide 3/10 |
|---|---:|---:|---:|---:|
| ssh_benign_only.log | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| ssh_bruteforce_seq.log | 7 / 6 | 3 / 2 | 0 / 0 | 8 / 7 |
| ssh_malformed_edge.log | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| ssh_mixed_realistic.log | 4 / 3 | 3 / 2 | 0 / 0 | 5 / 4 |

Across 16 file/profile combinations the comparator agreed with direct runs of both detectors, and supporting raw text matched the original file lines. At baseline the files yielded four threshold alerts and two sequence alerts. Together they represented four detected incidents. Parsing yielded 71 valid events (15 successes, 56 failures, including 18 invalid-user failures), 10 malformed lines and 16 ignored lines.

The separate fictional evaluation case defines three labelled incidents before running any detector. Its results validate the metric calculations.

| Profile | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Strict | 3 | 1 | 0 | 0.7500 | 1.0000 | 0.8571 |
| Baseline | 2 | 0 | 1 | 1.0000 | 0.6667 | 0.8000 |
| Relaxed | 0 | 0 | 3 | N/A | 0.0000 | N/A |

The benign-only file explicitly describes ordinary mistakes. At 1 failure in 5 minutes it generated three false-positive incidents. With the default profiles it generated none and all three ratios were undefined. For the remaining files the fixture notes establish parsing or rule expectations only, so classification counts and ratios are unavailable.

### Stage 6 dashboard and CSV evidence (14 December 2026)

| Check | Observed result |
|---|---|
| Syntax and regression | Python compilation succeeded. Exporter suite passed 12 checks in 0.12 s. Dashboard suite passed 8 in 6.90 s. Full suite passed 95 in 7.82 s. |
| Fixture selection and baseline | AppTest selected each fixture independently. Across the four runs the parser classified 97 lines as 71 valid, 10 malformed and 16 ignored. The 15 successes and 56 failures yielded 4 threshold alerts, 2 sequence alerts and 4 incidents. CSV row counts in benign, sequence, malformed and mixed file order were 0, 3, 0 and 3. |
| Controls and evidence | Tests checked numeric input bounds, stale-result clearing, a custom profile, the HIGH severity filter, the accepted login on mixed-file line 34, outcomes filtering and malformed lines 15, 16 and 33. |
| Uploads | A valid upload named like the benign fixture still showed N/A and used the selected year. Missing files, empty content, malformed-only text and invalid UTF-8 produced the expected messages. |
| CSV integrity | Tests compared all exported fields to detector alerts, checked evidence references, header-only output, embedded punctuation and line breaks, and spreadsheet-sensitive prefixes. |
| Local browser check | The headless Streamlit service returned `ok` from `/_stcore/health` on 127.0.0.1 port 8516. Chrome selected the mixed fixture, ran analysis, opened all four tabs and downloaded `ssh-sentinel-alerts.csv` (2,411 bytes), including the sequence evidence references 28–32 and 34. |

This evidence covers local functionality. Formal acceptance against instructor-provided logs remains pending.

## 5. Stage 7 final provisional validation (14 December 2026)

The Stage 6 run above is historical. The new Stage 7 run passed **95 tests in 6.22 seconds**. All six mandatory scenarios and TC-00 through TC-10 passed for the development fixtures. Four local Chrome downloads matched the active alert fields and evidence references. No new functional defect was found in the exercised cases. The application and tests required no changes.

| Evidence | Contents |
|---|---|
| [Full pytest transcript](evidence/test_results/pytest.txt) | Every collected test, interpreter, runner and measured duration |
| [End-to-end results](evidence/test_results/end_to_end.md) | Expected versus actual totals, per-fixture counts, direct detector comparison, CSV and raw evidence checks |
| [Traceability](evidence/test_results/traceability.md) | Required functions, six independently checked scenarios, other cases, code quality and pending acceptance items |
| [Report handover](REPORT_HANDOVER.md) | Six desktop screenshots with captions, source excerpts, current limitations and the official report order |

Commands executed from the repository root included the following. The browser connected only to the local app.

```bash
~/venv/bin/python -m compileall -q -f app.py src tests
~/venv/bin/python -m pytest -v > doc/evidence/test_results/pytest.txt 2>&1
~/venv/bin/python -m streamlit run app.py --server.headless=true --server.address=127.0.0.1 --server.port=8516
git diff --check
git status
```

Final instructor-format validation and the assessed demonstration require supplied logs. Stage 8 and Stage 9 remain pending.
