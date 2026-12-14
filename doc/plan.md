# Master Project Plan: P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)

**Course Context:** Year Two CyberOps Coding & Dashboard Project  
**Institution:** University of East London (UEL) | European Universities in Egypt (EUE)  
**Selected Specification:** Project 6 — SSH Authentication Log Brute-Force Detector (Level: Beginner | Team: 3–5 students)  
**Application Name:** SSH Sentinel  
**Application Type:** Modular Offline Streamlit Dashboard  
**Runtime Environment:** Python `3.14.0` (Existing Virtual Environment: `~/venv`)  
**Selected Innovation Enhancement:** Threshold Sensitivity Analysis  
**Mandatory Delivery Principle:** **CODE FIRST → TEST THE WORKING SOFTWARE → THEN REPORT WHAT WAS ACTUALLY BUILT**

> Related documentation in `doc/`:
> - [steps.md](./steps.md) — Official stage-by-stage development roadmap (`Stage 0` through `Stage 9`).
> - [explanation.md](./explanation.md) — Detailed technical explanations of each stage, runtime data states, and viva Q&A preparation.
> - [TEST_PLAN.md](./TEST_PLAN.md) — Stage 0 smoke test verification and planned cybersecurity validation matrix (`TC-00` – `TC-10`).

---

## 1. Project Overview, Objectives & Current Status

### Cybersecurity Problem
Linux servers running OpenSSH (`sshd`) record authentication events in local text logs. Repeated failed SSH login attempts may indicate automated brute-force password guessing, or they may stem from benign user typing mistakes. Moreover, a **successful login immediately following repeated failures** demands higher-priority analyst review because it can reflect either legitimate password recovery or a successful credential-guessing attempt.

### Project Objective
Design, implement, and validate **SSH Sentinel**, a modular offline Python and Streamlit dashboard that:
1. Imports local, instructor-approved and controlled synthetic Linux SSH authentication log files safely offline.
2. Extracts `timestamp`, `source_ip`, `username`, and authentication `result` while preserving original log lines and 1-based line numbers.
3. Normalizes year-less syslog timestamps using a configurable reference year and reports malformed authentication records cleanly without crashing.
4. Groups failed authentication attempts separately by `(source_ip, username)` and detects repeated failures within configurable rolling time windows.
5. Detects successful authentication events occurring after repeated in-window failures as higher-priority review alerts.
6. Evaluates false-alarm versus missed-detection trade-offs via **Threshold Sensitivity Analysis** across multiple `(threshold, time_window)` profiles.
7. Presents explainable alerts with original supporting raw log lines across a four-tab Streamlit dashboard and exports alert summaries to CSV.

### Current Implementation vs. Planned Status
- **Implemented (`Stage 0` & `Stage 0.1` — Completed):** Repository scaffolding, modular `src/` and `tests/` package structure, minimal verification Streamlit entry point (`app.py`), local Streamlit telemetry opt-out (`.streamlit/config.toml`), pinned dependencies (`requirements.txt` validated on Python `3.14.0` in `~/venv`), `TC-00` import smoke test, and aligned project documentation.
- **Planned (`Stages 1 – 9` — Not Yet Implemented):** Approved log format inspection, synthetic datasets, data models, regex parser, rolling-window threshold engine, sequence detector, Threshold Sensitivity Analysis engine, four functional dashboard tabs, CSV exporter, `TC-01`–`TC-10` cybersecurity tests, 16-section academic report, and live demonstration.

---

## 2. Safety, Ethical & Scope Boundaries

In strict compliance with **Section 3.3** and **Project 6** of the UEL/EUE CyberOps Project Brief:
- **Strictly Offline & Passive:** Reads local prepared log files only (`data/approved_samples/` and `data/synthetic/`).
- **Zero Active Network or Attack Activity:** Never performs live SSH connections, authentication attempts, password guessing, live network monitoring, port scanning, or external threat-intelligence API calls.
- **Zero Automated Blocking:** Never modifies host firewall rules, user accounts, or operating-system settings.
- **Approved & Synthetic Data Only:** Uses instructor-provided samples and synthetic records with fictional usernames and RFC 5737 / RFC 1918 non-routable IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `10.0.0.0/8`).
- **Focused Scope:** Excludes unnecessary database persistence, external APIs, and out-of-scope detection rules so every module remains clean, verifiable, and maintainable.
- **Evidence-Based CyberOps Framing:** Every alert is presented as an **indicator requiring human analyst review**, never as conclusive proof of compromise, and default thresholds are explicitly documented as **configurable teaching values rather than universal security standards**.

---

## 3. Alignment with Official Assessment Criteria (100%)

| Assessment Component | Weight | Planned Evidence & Project Alignment |
|---|---|---|
| **Working Software Implementation** | **25%** | Modular Python `3.14.0` codebase (`src/` + `app.py`), clean separation of parsing/detection/UI concerns, reproducible `requirements.txt` and `README.md`, and clear individual module ownership. |
| **Cybersecurity Logic & CyberOps Understanding** | **30%** | Accurate OpenSSH log field extraction (including `invalid user` entries), rolling time-window failure counting by `(source_ip, username)`, higher-priority sequence correlation (`success after repeated failures`), explicit missing-year assumptions, and balanced false-positive / false-negative interpretation. |
| **Innovation & Individual Contribution** | **15%** *(includes 5/100 code-enhancement marks)* | Functional, tested, and documented **Threshold Sensitivity Analysis** (`src/comparator.py` + Dashboard Tab 3) comparing alert outcomes across multiple `(threshold, time_window)` configurations, paired with attributable per-student module contributions. |
| **Testing & Validation** | **10%** | Automated `pytest` suite (`tests/test_*.py`) and `doc/TEST_PLAN.md` validating normal, suspicious, invalid, and boundary scenarios (`TC-00`–`TC-10`) with expected versus actual outcomes. |
| **Technical Documentation** | **15%** | Complete 16-section academic technical report authored **after** software testing, featuring real architecture diagrams, data dictionary, code excerpts, actual Streamlit screenshots, test results, and technical limitations. |
| **Demonstration & Communication** | **5%** | Live offline demonstration of `SSH Sentinel` using approved logs where each student explains and defends the module/functions they implemented. |

---

## 4. Planned Functional Scope & Dashboard Design

### 4.1 Mandatory Core Features (`P6.F` & `P6.G` — Planned for Stages 1–6)
1. **Local Log Ingestion & Error Isolation (`F.1`, `G.1–G.2`):** Read local SSH authentication text files line by line, returning structured event objects for valid authentication records and structured parse-issue objects for malformed authentication records without crashing.
2. **Field Extraction & Evidence Preservation (`F.2`, `F.5`, `G.3`):** Extract `timestamp`, `source_ip`, `username` (handling both existing accounts and `invalid user` attempts), and authentication `result` (`FAILURE` / `SUCCESS`), while preserving 1-based `line_number` and untouched `raw_line`.
3. **Timestamp Normalization (`G.4`):** Normalize syslog timestamps into Python `datetime` objects using a configurable reference year and document missing-year assumptions clearly.
4. **Rolling-Window Grouping & Failure Threshold Detection (`F.3`, `F.4`, `G.5–G.6`):** Group failed attempts separately by `(source_ip, username)`, count failures inside a configurable rolling window (e.g., default `5` minutes), and trigger explainable threshold-breach alerts when count $\ge$ configurable threshold (e.g., default `5` failures).
5. **Sequence Detection — Success After Repeated Failures (`F.4`, `G.7`, `H.4`):** Detect when a successful login occurs for `(source_ip, username)` within the configured window after $\ge$ threshold failed attempts, generating a higher-priority review alert linking all preceding failed lines and the subsequent accepted line.
6. **Explainable Alerts with Original Log Lines (`F.5`, `G.8`):** Display plain-language CyberOps explanations, measured counts versus configured parameters, timestamps, and exact original supporting log lines with line numbers.
7. **CSV Alert-Summary Export (`F.6`, `G.10`):** Export structured alert summaries (alert metadata, detection settings, plain-language explanation, and supporting evidence line numbers/raw excerpts) to CSV for offline reporting and download.

### 4.2 Selected Innovation Enhancement (`Section 6` & `P6 Extension` — Planned for Stage 5)
- **Threshold Sensitivity Analysis (`src/comparator.py`):** Evaluates the loaded authentication dataset across multiple `(threshold, window_minutes)` configurations side by side (e.g., strict, baseline teaching default, and relaxed profiles) and visualizes how alert counts shift by alert type—enabling empirical discussion of **false alarms (false positives) versus missed detections (false negatives)**.

### 4.3 Four-Tab Streamlit Dashboard Structure (`app.py` — Planned for Stage 6)
Sidebar controls will allow selecting approved/synthetic log files, configuring the failure threshold, rolling time window (minutes), and reference year, and downloading the CSV alert summary. Main content will be organized into four tabs:
1. **Tab 1 — Overview:** Dataset KPI metrics (total lines, parsed SSH auth events, malformed lines, threshold alerts, sequence alerts) and visual summaries (Plotly authentication timeline and top source IPs / target usernames).
2. **Tab 2 — Security Alerts & Evidence:** Filterable alert table displaying severity/priority, rule type, `(source_ip, username)`, failure count, time range, plain-language CyberOps explanation, and expandable drill-down panels revealing the exact original log lines and line numbers, plus CSV summary download.
3. **Tab 3 — Threshold Sensitivity Analysis:** Comparative table and Plotly chart contrasting detection counts across multiple threshold and time-window profiles, accompanied by analyst guidance on tuning trade-offs.
4. **Tab 4 — Log Explorer & Data Quality:** Searchable table of normalized authentication events alongside a dedicated parse-issue report detailing malformed lines, line numbers, raw text, and failure reasons.

---

## 5. Modular System Architecture

### Planned Data Flow
```mermaid
flowchart LR
    L["Approved / Synthetic Local SSH Log"] --> P["src/parser.py<br/>Field Extraction, Year Normalization & Parse Issues"]
    P --> E["Normalized Events<br/>(src/models.py)"]
    P --> Q["Malformed Line Issues<br/>(Tab 4: Data Quality)"]
    E --> T["src/threshold_detector.py<br/>Rolling-Window Failure Detection"]
    E --> S["src/sequence_detector.py<br/>Success-After-Failures Detection"]
    E --> C["src/comparator.py<br/>Threshold Sensitivity Analysis"]
    T --> A["Explainable Security Alerts + Raw Evidence"]
    S --> A
    A --> X["src/exporter.py<br/>CSV Alert Summary"]
    A --> U["app.py<br/>4-Tab Streamlit Dashboard"]
    C --> U
    Q --> U
    X --> U
```

### Repository Structure
```text
CyberDevOps/
├── app.py                        # Main Streamlit application entry point (Stage 0 scaffold active)
├── requirements.txt              # Pinned Python 3.14.0 dependencies
├── README.md                     # Setup, environment activation, usage, and status
├── .gitignore                    # Git hygiene exclusions
├── .streamlit/
│   └── config.toml               # Disables Streamlit usage telemetry
├── src/
│   ├── __init__.py
│   ├── models.py                 # Shared dataclasses: events, parse issues, configs, alerts
│   ├── config.py                 # Centralized paths and configurable teaching defaults
│   ├── parser.py                 # SSH log parsing, timestamp normalization, malformed lines
│   ├── threshold_detector.py     # Rolling-window failure grouping & threshold detection
│   ├── sequence_detector.py      # Success-after-repeated-failures sequence detection
│   ├── comparator.py             # Threshold Sensitivity Analysis comparison engine
│   └── exporter.py               # CSV alert-summary generation
├── data/
│   ├── approved_samples/         # Offline instructor-provided SSH authentication logs
│   ├── synthetic/                # Controlled synthetic validation datasets
│   └── DATA_DICTIONARY.md        # Approved format specification and field definitions
├── tests/
│   ├── __init__.py
│   ├── test_parser.py            # Stage 0 smoke test (active) + parser unit tests (planned)
│   ├── test_threshold.py         # Rolling-window threshold & grouping tests (planned)
│   ├── test_sequence.py          # Sequence detection tests (planned)
│   ├── test_comparator.py        # Threshold sensitivity comparison tests (planned)
│   └── test_exporter.py          # CSV export integrity tests (planned)
├── exports/                      # Generated CSV outputs (ignored by Git except .gitkeep)
└── doc/
    ├── plan.md                   # Master project plan
    ├── steps.md                  # Official stage-by-stage development roadmap
    ├── explanation.md            # Stage & detection logic explanations
    └── TEST_PLAN.md              # Test scenarios and validation tracking
```

---

## 6. Technology Stack (Validated on Python 3.14.0)

| Layer | Technology / Package | Version / Source | Responsibility |
|---|---|---|---|
| **Language & Venv** | Python | `3.14.0` (`~/venv`) | Core runtime environment validated in Stage 0. |
| **Core Parsing & Logic** | `re`, `datetime`, `dataclasses`, `collections`, `ipaddress`, `csv`, `pathlib` | Python Standard Library | Deterministic regex parsing, IP validation, rolling time windows, typed models, and CSV serialization. |
| **Web Dashboard** | `streamlit` | `1.68.0` (pinned) | Offline four-tab interactive CyberOps interface (`app.py`). |
| **Data Aggregation** | `pandas` | `3.1.2` (pinned) | Structured DataFrames for event filtering, alert tables, and sensitivity comparisons. |
| **Visualizations** | `plotly` | `7.2.0` (pinned) | Interactive timeline and threshold sensitivity charts. |
| **Automated Testing** | `pytest` | `9.2.0` (pinned) | Modular automated verification across `tests/test_*.py`. |

---

## 7. Development Roadmap Overview

Detailed step-by-step tasks and exit checks are maintained in [steps.md](./steps.md):

| Stage | Stage Title | Current Status |
|---|---|---|
| **Stage 0** | Environment Setup & Project Scaffolding | **Completed** |
| **Stage 0.1** | Project Documentation Alignment | **Completed** |
| **Stage 1** | Approved Log Format Inspection & Synthetic Dataset Preparation | Planned |
| **Stage 2** | Data Models & Log Parser | Planned |
| **Stage 3** | Threshold Detection Engine | Planned |
| **Stage 4** | Sequence Detection Engine | Planned |
| **Stage 5** | Innovation & Threshold Sensitivity Analysis | Planned |
| **Stage 6** | Streamlit Dashboard & CSV Export | Planned |
| **Stage 7** | Testing & Validation | Planned |
| **Stage 8** | Technical Report | Planned |
| **Stage 9** | Live Demonstration | Planned |

---

## 8. Testing & Validation Summary

Full test specifications and status placeholders are maintained in [TEST_PLAN.md](./TEST_PLAN.md). No cybersecurity detection tests are claimed passed prior to implementation:

- **Executed in Stage 0:**
  - **TC-00 (`tests/test_parser.py` — `PASSED`):** Verifies `streamlit`, `pandas`, `plotly`, `pytest`, `app`, and all `src.*` scaffold modules import cleanly in `~/venv` (`Python 3.14.0`).
- **Planned for Stages 2 – 7 (`TODO`):**
  - **TC-01:** Single failed login does not trigger threshold (`test_threshold.py`).
  - **TC-02:** Repeated failures within configured rolling window trigger alert with original lines (`test_threshold.py`).
  - **TC-03:** Failures outside configured window are evaluated separately (`test_threshold.py`).
  - **TC-04:** Successful authentication following repeated failures triggers higher-priority review alert (`test_sequence.py`).
  - **TC-05:** Malformed log lines are reported cleanly without crashing (`test_parser.py`).
  - **TC-06:** Separate source IP grouping isolation (`test_threshold.py`).
  - **TC-07:** Accurate `invalid user` username extraction (`test_parser.py`).
  - **TC-08:** Separate username grouping isolation for the same source IP (`test_threshold.py`).
  - **TC-09:** Threshold Sensitivity Analysis produces predictable comparative counts (`test_comparator.py`).
  - **TC-10:** CSV export integrity matches generated alerts and supporting line numbers (`test_exporter.py`).

---

## 9. Team Member Responsibilities & Individual Accountability

Aligned with **Project 6 Section I** and **Section 6** so every student implements, tests, and explains a clearly attributable component:

| Team Member | Assigned Modules | Core Responsibilities | Live Demo Explanation Focus |
|---|---|---|---|
| **Student 1** | `src/models.py`, `src/config.py`, `src/parser.py`, `data/DATA_DICTIONARY.md`, `tests/test_parser.py` | Shared dataclasses, teaching baseline defaults, regex field extraction (`timestamp`, `source_ip`, `username`, `result`), missing-year normalization, malformed-line handling, and parser tests (`TC-05`, `TC-07`). | Explain regex extraction (including `invalid user`), reference-year normalization, and safe malformed-line isolation. |
| **Student 2** | `src/threshold_detector.py`, `tests/test_threshold.py` | Grouping failed logins by `(source_ip, username)`, configurable rolling time-window failure counting, alert consolidation, raw evidence linking, and threshold/grouping tests (`TC-01`–`TC-03`, `TC-06`, `TC-08`). | Explain rolling-window logic versus fixed clock buckets, IP/user isolation, and why default thresholds are teaching baselines. |
| **Student 3** | `src/sequence_detector.py`, `tests/test_sequence.py` | Correlating `SUCCESS` events following repeated in-window failures for `(source_ip, username)`, higher-priority severity escalation, plain-language CyberOps explanations, and sequence tests (`TC-04`). | Explain why success-after-failures warrants priority analyst review without automatically proving compromise. |
| **Student 4** | `src/comparator.py`, `src/exporter.py`, `tests/test_comparator.py`, `tests/test_exporter.py` | Implementing Threshold Sensitivity Analysis across multiple `(threshold, window)` profiles, CSV summary serialization preserving evidence references, and tests (`TC-09`, `TC-10`). | Explain threshold sensitivity trade-offs (false positives vs. missed detections) and CSV evidence traceability. |
| **Student 5** | `app.py`, `data/synthetic/`, `doc/TEST_PLAN.md`, Report Integration | Building the four-tab Streamlit dashboard (`Overview`, `Security Alerts & Evidence`, `Threshold Sensitivity Analysis`, `Log Explorer & Data Quality`), Plotly charts, synthetic test logs, end-to-end validation, and 16-section report integration. | Demonstrate the four dashboard tabs live, interactive threshold controls, data-quality reporting, and overall test validation. |

*(Adaptation for 3–4 student teams: In a 4-student team, Student 5's report integration is shared across all members while Student 4 and Student 5 split `exporter.py` and `app.py`; in a 3-student team, Student 1 owns Models/Parser, Student 2 owns Threshold/Sequence Detectors, and Student 3 owns Comparator/Exporter/Streamlit Dashboard.)*

---

## 10. Required Deliverables & Official 16-Section Report Structure

### Mandatory Deliverables
1. **Working Software (`SSH Sentinel`):** Complete modular Python source code (`app.py`, `src/`, `tests/`), pinned `requirements.txt`, `.streamlit/config.toml`, and reproducible `README.md`.
2. **Approved & Synthetic Datasets + Data Dictionary:** Approved sample logs (`data/approved_samples/`), controlled synthetic test logs (`data/synthetic/`), `data/DATA_DICTIONARY.md`, and sample exported CSV summaries.
3. **Technical Report (16 Sections):** Authored **only after** building and testing the working software:
   1. Cover page, project title, course, team members, and submission date.
   2. Abstract and project concept.
   3. Problem statement, objectives, scope, and limitations.
   4. Relevant CyberOps concepts (SSH authentication logging, brute-force indicators, rolling windows, threshold tuning, false-positive handling).
   5. Functional and non-functional requirements.
   6. System architecture and workflow diagram.
   7. Input data description and data dictionary (including missing-year timestamp assumption).
   8. Development environment, tools, and libraries (`Python 3.14.0`, standard library, `Streamlit`, `Pandas`, `Plotly`, `Pytest`).
   9. Application design: modules and functions *(database design explicitly noted as Not Applicable)*.
   10. Implementation: actual code excerpts, regex patterns, rolling-window threshold rule, sequence rule, and Threshold Sensitivity Analysis.
   11. Installation, configuration, and Streamlit dashboard user guide.
   12. Actual `SSH Sentinel` dashboard screenshots (all four tabs and CSV export) and feature explanation.
   13. Testing plan, test cases (`TC-00`–`TC-10`), expected and actual results.
   14. Results analysis: false positives, missed detections, threshold sensitivity findings, and technical limitations.
   15. Individual contribution statement (attributing exact files, functions, and tests to each student).
   16. Conclusion, future improvements, and academic references.
4. **Live Demonstration:** Interactive offline demonstration using approved logs where every student explains at least one module/function they implemented.
