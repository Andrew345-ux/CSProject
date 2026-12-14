# SSH Sentinel — SSH Authentication Log Brute-Force Detector

**Project P6 · Year Two CyberOps · University of East London / European Universities in Egypt**

SSH Sentinel is a local Streamlit dashboard that helps students investigate repeated failures in Linux SSH authentication logs. A burst of failures can indicate password guessing, ordinary typing mistakes or a misconfigured script. A successful login after a burst merits higher-priority review. Both alerts require investigation.

The project turns raw logs into structured events, checks two rules, compares detection settings and lets you inspect the exact lines behind each alert. It analyzes existing files offline and performs no live SSH connections or authentication attempts. Use the bundled fictional fixtures or instructor-approved logs.

```mermaid
flowchart LR
    A["Local SSH log"] --> B["Parse events and record data quality"]
    B --> C["Run threshold and sequence rules"]
    C --> D["Compare settings and group overlapping alerts"]
    D --> E["Inspect results and original lines in the dashboard"]
    E --> F["Download the active alert summary as CSV"]
```

## 1. System requirements

| Software | Purpose | Official link |
|---|---|---|
| Python 3.14.0 | The version used for development and Stage 7 validation. Choose the installer or distribution package for your operating system. | [Python 3.14.0 release and downloads](https://www.python.org/downloads/release/python-3140/) |
| pip | Installs the Python packages into the virtual environment. Check it using `python -m pip --version`. | [pip installation guide](https://pip.pypa.io/en/stable/installation/) |
| A modern web browser | Displays the local dashboard. Chrome and Edge are examples. | [Download Chrome](https://www.google.com/chrome/) |
| Visual Studio Code (optional) | Opens the project folder and provides an integrated terminal. | [Download VS Code](https://code.visualstudio.com/download) |
| Git (optional) | Downloads a working copy if you choose the clone method. | [Download Git](https://git-scm.com/downloads/) |

Internet access is normally needed to download the project, software and Python packages. After installation, analysis runs locally and works offline. Linux, Kali Linux, Docker, an SSH server, a database and external APIs are unnecessary. The input logs can come from Linux even when the dashboard is running on another operating system.

## 2. Download and open the project

**ZIP method.** Open the repository page, select **Code → Download ZIP**, and extract the archive. If your instructor provides a ZIP, extract that copy instead. Open the folder that directly contains `app.py` and `requirements.txt`. [CSProject repository](https://github.com/Andrew345-ux/CSProject)

**Git method.** Open a terminal in the folder where you want to store the project and run:

```bash
git clone https://github.com/Andrew345-ux/CSProject.git
cd CSProject
```

Run the remaining commands from the project root. In VS Code, open the folder with **File → Open Folder**, then choose **Terminal → New Terminal**. You can also use `cd "path to the project folder"` in an existing terminal. On Windows CMD, use `cd /d "path to the project folder"` if the folder is on another drive. Check that `dir` on Windows or `ls` on macOS/Linux lists both `app.py` and `requirements.txt`.

## 3. First-time setup on Windows

### Using VS Code Terminal (Recommended)

1. Open the extracted or cloned project folder in VS Code (**File → Open Folder**, selecting the folder that contains `app.py` and `requirements.txt`).
2. Open the integrated terminal (**Terminal → New Terminal**, or press `` Ctrl + ` ``).
3. Check Python, create `.venv`, install dependencies, run tests, and start the dashboard. Calling `.\.venv\Scripts\python.exe` directly works in VS Code's default **PowerShell** terminal without needing to change Windows execution policy:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address=127.0.0.1
```

### Command Prompt (CMD) alternative

If you prefer **Command Prompt (CMD)** instead of PowerShell, open CMD in the project root and run:

```cmd
python --version
python -m pip --version
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m pytest -v
python -m streamlit run app.py --server.address=127.0.0.1
```

*(In PowerShell, you can also activate with `.\.venv\Scripts\Activate.ps1` if script execution is enabled.)*

## 4. First-time setup on macOS or Linux

Open a terminal in the project root. Check that `python3` points to the expected Python version before creating the environment. If your system has multiple versions, use `python3.14` for the check and environment creation when that command is available.

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip --version
python -m pip install -r requirements.txt
python -m pytest -v
python -m streamlit run app.py --server.address=127.0.0.1
```

### Existing development environment

On the original development machine, `~/venv` already contains the project's packages. Open the project in VS Code (**Terminal → New Terminal**) and activate `~/venv`:

```bash
source ~/venv/bin/activate
python -m pytest -v
python -m streamlit run app.py --server.address=127.0.0.1
```

## 5. Open, stop and restart the dashboard

On the **first run**, Streamlit may display a welcome prompt asking for an email address—simply press **Enter** (leave it blank) to skip it once and start the server.

After Streamlit starts, open [http://localhost:8501](http://localhost:8501) or [http://127.0.0.1:8501](http://127.0.0.1:8501) (or `Ctrl + Click` the URL printed in the VS Code terminal). If the terminal shows a different local port, use the URL printed there. Keep the terminal open while using the dashboard. To stop the server, press **Ctrl+C** in that terminal.

On later sessions, open the project in VS Code (**Terminal → New Terminal**) or a system terminal in the project root and reuse the environment. Package installation is a one-time step for each virtual environment.

**Windows (VS Code PowerShell — Recommended)**

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address=127.0.0.1
```

**Windows (CMD)**

```cmd
.venv\Scripts\activate.bat
python -m streamlit run app.py --server.address=127.0.0.1
```

**macOS/Linux**

```bash
# If using a project-local .venv:
source .venv/bin/activate

# Or on the existing macOS development environment:
source ~/venv/bin/activate

python -m streamlit run app.py --server.address=127.0.0.1
```

## 6. Use SSH Sentinel

1. **Choose a log.** Start the application and open its local URL. In the sidebar, select **Synthetic fixture**, then choose a file from **Synthetic dataset**. Try `ssh_mixed_realistic.log` first to see both alert rules and malformed records. To use instructor-approved data, choose **Local upload** and select a UTF-8 text file ending in `.log` or `.txt`.
2. **Set the detection options.** The **Failure threshold** is the number of failures needed for the rule. **Time window (minutes)** controls how close together the events must be. Both rules group events by source IP and username. **Reference year** supplies the missing year in traditional syslog timestamps. The teaching defaults are **5 failures**, **5 minutes** and **2026**.
3. **Select Analyze Logs.** Changing the file or any setting clears the previous analysis. Select **Analyze Logs** again to calculate the new results.
4. **Review the four tabs.**

   | Tab | How to use it |
   |---|---|
   | **Overview** | Check total lines, valid authentication events, successful and failed logins, alerts and detected incidents. The charts show authentication outcomes and alert severity. Several alerts can share evidence and count as one incident. |
   | **Security Alerts & Evidence** | Filter by severity and use **Inspect alert** to select an alert ID. Read the rule explanation and check the numbered original log lines. `RULE-BF-01` flags repeated failures at MEDIUM severity. `RULE-SEQ-02` flags a successful login after repeated failures at HIGH severity. |
   | **Threshold Sensitivity Analysis** | Compare Strict, Baseline and Relaxed profiles using the same file. They use thresholds of 3, 5 and 8 failures over five minutes. Your settings appear as **Selected** when they differ from the defaults. A lower threshold can flag shorter bursts and ordinary typing mistakes. TP, FP, FN, precision, recall and F1 show **N/A** when independent labels are unavailable or a ratio is undefined. |
   | **Log Explorer & Data Quality** | Filter parsed events by authentication result or username. Check timestamps, source IPs, invalid-user flags and line numbers. See separate counts for valid, malformed and ignored records. The malformed table shows the original text and the parser's reason. |

5. **Save a summary.** In **Security Alerts & Evidence**, click **Download all alerts (CSV)**. The CSV includes every alert in the active analysis, with settings, explanation and source line references. The severity filter only changes the table. A run with zero alerts produces a CSV containing column headers.

## 7. Libraries and technologies

### Third-party packages

Install these four directly used packages together with `python -m pip install -r requirements.txt`. pip also installs the dependencies they require, so you do not need to download those packages separately.

| Package and version | Purpose and reason for use | Project files |
|---|---|---|
| `streamlit==1.68.0` | Builds the local dashboard, controls, tables and download button in Python. Its built-in AppTest exercises the dashboard in tests. | `app.py`, `tests/test_dashboard.py`, `tests/test_parser.py` import check |
| `pandas==3.1.2` | Organizes profile results into named table columns for the dashboard and charts. | `app.py`, `tests/test_parser.py` import check |
| `plotly==7.2.0` | Builds interactive bar charts for authentication outcomes, severity and profile comparisons. | `app.py`, `tests/test_parser.py` import check |
| `pytest==9.2.0` | Runs the automated test suite. Fixtures and parameterized cases make it easier to test multiple inputs. | All six `tests/test_*.py` files |

### Python standard library

These modules come with Python. None requires a separate installation.

| Module | Purpose and reason for use | Project files |
|---|---|---|
| `re` | Matches known syslog headers and SSH authentication message patterns. | `src/parser.py` |
| `datetime` | Represents validated timestamps and calculates elapsed time for detection windows. | `src/models.py`, `src/parser.py`, both detector modules, `src/comparator.py`, `tests/test_{parser,threshold,sequence,comparator}.py` |
| `dataclasses` | Defines readable records for events, alerts and comparison results, and copies records with selected fields updated. | `src/models.py`, `src/comparator.py`, `tests/test_comparator.py`, `tests/test_exporter.py` |
| `collections` | Provides groups keyed by actor and queues for rolling windows and incident matching. | `src/threshold_detector.py`, `src/sequence_detector.py`, `src/comparator.py` |
| `collections.abc` | Describes which input collections functions accept, such as iterables or ordered sequences. | `src/parser.py`, both detector modules, `src/comparator.py`, `src/exporter.py` |
| `ipaddress` | Validates and normalizes IPv4 and IPv6 addresses without custom address rules. | `src/parser.py` |
| `csv` | Handles CSV rows, quoting and commas, and reads exports back during tests. | `src/exporter.py`, `tests/test_exporter.py` |
| `pathlib` | Builds file paths and opens local files using the operating system's path conventions. | `src/config.py`, `src/parser.py`, `tests/test_parser.py` |
| `io` | Uses `StringIO` to read uploaded text and handle CSV contents in memory. | `app.py`, `src/exporter.py`, `tests/test_exporter.py` |
| `typing` | Uses `Literal` to describe the two allowed authentication result values. | `src/models.py` |
| `hashlib` | Compares fixture hashes before and after parsing to check that the input file stays intact. | `tests/test_parser.py` |
| `importlib` | Checks that the dependencies and application modules can be imported. | `tests/test_parser.py` |
| `os` | Checks whether the current test environment can exercise file-permission errors. | `tests/test_parser.py` |
| `random` | Shuffles test inputs with a fixed seed to check that result ordering is deterministic. | `tests/test_threshold.py`, `tests/test_sequence.py`, `tests/test_comparator.py` |

## 8. Project structure

```text
CyberDevOps/
├── app.py                         # Dashboard entry point and user workflow
├── requirements.txt              # Exact third-party package versions
├── README.md                     # Installation and user guide
├── .gitignore                    # Excludes local environments, caches and generated CSVs
├── .streamlit/
│   └── config.toml               # Dark theme and usage-statistics setting
├── UEL_EUE_CyberOps_Student_Project.pdf
├── UEL_EUE_CyberOps_Student_Project (1).md
├── src/
│   ├── __init__.py               # Application package marker
│   ├── models.py                 # Event, issue, settings and alert records
│   ├── config.py                 # Paths, teaching defaults and input validation
│   ├── parser.py                 # Log parsing, normalization and record classification
│   ├── threshold_detector.py     # Repeated failures in a rolling window
│   ├── sequence_detector.py      # Success after repeated failures and alert combination
│   ├── comparator.py             # Profile comparison, incident grouping and metrics
│   └── exporter.py               # In-memory CSV with evidence references
├── tests/
│   ├── __init__.py               # Test package marker
│   ├── test_parser.py            # Imports, configuration, parser and fixture checks
│   ├── test_threshold.py         # Failure grouping, threshold and timing boundaries
│   ├── test_sequence.py          # Higher-priority alerts, ordering and evidence
│   ├── test_comparator.py        # Profiles, incident grouping and evaluation
│   ├── test_exporter.py          # CSV fields, quoting and formula-like input
│   └── test_dashboard.py         # Streamlit inputs, state, analysis and results
├── data/
│   ├── DATA_DICTIONARY.md        # Supported provisional log format and fields
│   ├── approved_samples/        # Placeholder for instructor-provided data
│   └── synthetic/               # Four fictional fixtures and their expected results
│       ├── EXPECTED_RESULTS.md
│       ├── ssh_benign_only.log
│       ├── ssh_bruteforce_seq.log
│       ├── ssh_malformed_edge.log
│       └── ssh_mixed_realistic.log
├── exports/                     # Placeholder. The browser saves downloads to your chosen location.
└── doc/
    ├── plan.md                  # Original proposal and assessment mapping
    ├── steps.md                 # Development roadmap and current status
    ├── explanation.md           # Technical workflow and implementation explanation
    ├── TEST_PLAN.md             # Test scenarios and validation history
    ├── REPORT_HANDOVER.md       # Report sources, excerpts and screenshot index
    └── evidence/
        ├── screenshots/         # Six screenshots from the Stage 7 desktop run
        └── test_results/
            ├── pytest.txt       # Complete verbose pytest output
            ├── end_to_end.md    # Expected and observed fixture results
            └── traceability.md  # Requirements, scenario checks and limitations
```

The two university brief files contain the official P6 requirements. The screenshot index identifies which file and settings appear in each capture. [Report handover](doc/REPORT_HANDOVER.md)

## 9. Testing and validation

From the project root, activate your environment and run the complete suite or name a test module:

```bash
python -m pytest -v
python -m pytest -v tests/test_parser.py
python -m pytest -v tests/test_dashboard.py
```

Use any of the six test module paths in the project tree to run that module by itself.

The saved Stage 7 run recorded **95 passed in 6.22 seconds** on the macOS development machine with Python 3.14.0 and the provisional synthetic fixtures. Desktop Chrome was used for the local dashboard and CSV download checks. The evidence covers that development environment. Independent Windows and Linux validation remains pending. [Full pytest output](doc/evidence/test_results/pytest.txt) · [End-to-end results](doc/evidence/test_results/end_to_end.md)

The six required university test scenarios passed on those fixtures:

1. One failed login stays below the baseline threshold.
2. Repeated failures within the configured window raise an alert.
3. Failures outside the configured window are counted separately.
4. A successful login following repeated failures raises a higher-priority alert.
5. Malformed log lines are reported.
6. Failures from different source IPs are grouped separately.

Stages 0–7 are complete on provisional data. Validation against the instructor's exact log format, the formal report and the live demonstration remain pending. [Requirements and test evidence](doc/evidence/test_results/traceability.md) · [Test plan](doc/TEST_PLAN.md) · [Roadmap](doc/steps.md)

## 10. Troubleshooting

| Problem | What to check |
|---|---|
| Python command is unrecognized | Reopen the terminal after installing Python. On Windows, check that the installer made Python available on PATH, or try `py -3.14 --version` if you have the Python launcher. You can then use `py -3.14 -m venv .venv`. On macOS/Linux, try `python3` or `python3.14`. |
| pip command is unrecognized | Run `python -m pip --version` inside the environment. If it reports a missing module, follow the [official pip installation guide](https://pip.pypa.io/en/stable/installation/). |
| Virtual environment will not activate | Confirm you created `.venv` in this folder and chose the activation command for your shell. For PowerShell restrictions, use `.\.venv\Scripts\python.exe` directly as shown above. If Linux cannot create a virtual environment, check your distribution's package instructions for Python's venv support. |
| A Python library is missing | Use the same environment for installation and startup. Run `python -m pip install -r requirements.txt` in that environment. |
| Streamlit command is unrecognized | Use `python -m streamlit run app.py --server.address=127.0.0.1`. If Python reports that Streamlit is missing, install the project requirements in that environment. |
| Python cannot find `app.py` or `requirements.txt` | Change to the extracted or cloned project folder. Both files should appear in `dir` or `ls`. |
| Dependencies fail to install | Check internet access, the Python version and the first package error. If pip reports that no matching distribution exists, record the package name, Python version and operating system and share the error with the project team. |
| Browser does not open | Keep Streamlit running and open the local URL shown in the terminal manually. |
| Port 8501 is in use | Stop the earlier SSH Sentinel session with **Ctrl+C** or run `python -m streamlit run app.py --server.address=127.0.0.1 --server.port=8502` and open [http://127.0.0.1:8502](http://127.0.0.1:8502). |
| Input is empty, unsupported or malformed | Confirm that the file is UTF-8 text and uses the [provisional OpenSSH format](data/DATA_DICTIONARY.md). Check **Log Explorer & Data Quality** for the reason associated with each malformed line. Run a bundled fixture to check the application while the input format is being reviewed. |
