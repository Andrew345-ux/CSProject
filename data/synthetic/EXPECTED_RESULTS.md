# Ground Truth & Expected Results — Synthetic SSH Datasets (Stage 1)

**Project:** P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)  
**Specification Status:** **Provisional Stage 1 Ground Truth (Defined Independently of Implementation)**  

> [!WARNING]
> **Important Methodological Notice:**  
> 1. **Not Actual Test Execution Results:** The counts, line references, and alert outcomes below are **independent mathematical ground-truth specifications** derived directly from the synthetic log fixtures and Project 6 rules. Parsing, detection, sensitivity comparison, and CSV export modules have **not** been implemented or executed yet.  
> 2. **Pending Instructor Format Verification:** These synthetic fixtures use the provisional RFC 3164 OpenSSH format documented in [DATA_DICTIONARY.md](../DATA_DICTIONARY.md) and must be reviewed against the instructor-provided dataset once supplied.

---

## 1. Baseline Detection Assumptions Used for Ground Truth

Unless a specific **Threshold Sensitivity Analysis (`TC-09`)** profile states otherwise, expected detection outcomes below are calculated using the baseline teaching configuration:
- **`reference_year`:** `2026`
- **`failure_threshold`:** `5` failed attempts
- **`window_minutes`:** `5` minutes (inclusive rolling window: `[event_time - 5 minutes, event_time]`, i.e., `0 <= delta <= 300 seconds`)
- **Grouping Key:** Exact `(source_ip, username)` tuple
- **Burst Consolidation:** Continuous failed attempts for the same `(source_ip, username)` within an active breached rolling window consolidate into **1 Threshold Breach Alert** referencing all supporting failed lines in that burst.
- **Sequence Rule Independence:** When a `SUCCESS` login occurs within `window_minutes` after $\ge$ `failure_threshold` in-window failures for `(source_ip, username)`:
  - The failed burst produces **1 Threshold Breach Alert** (supporting lines = the failed attempts).
  - The post-failure login produces **1 Higher-Priority Sequence Alert** (supporting lines = the preceding in-window failed attempts + the `SUCCESS` line).

---

## 2. Dataset Summary Matrix

| Dataset File | Total Lines | Expected Valid | Expected Malformed | Expected Ignored | Expected Threshold Alerts (`5 / 5m`) | Expected Sequence Alerts (`5 / 5m`) | Total Expected Alerts (`5 / 5m`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ssh_benign_only.log` | **12** | **9** (`4 FAIL`, `5 SUCC`) | **0** | **3** | **0** | **0** | **0** |
| `ssh_bruteforce_seq.log` | **30** | **30** (`28 FAIL`, `2 SUCC`) | **0** | **0** | **2** | **1** | **3** |
| `ssh_malformed_edge.log` | **15** | **3** (`1 FAIL`, `2 SUCC`) | **7** | **5** | **0** | **0** | **0** |
| `ssh_mixed_realistic.log` | **40** | **29** (`23 FAIL`, `6 SUCC`) | **3** | **8** | **2** | **1** | **3** |

---

## 3. Detailed Per-Dataset Ground Truth & Line References

---

### 3.1 `ssh_benign_only.log` (12 Lines)
- **Purpose:** Verify zero false alarms on routine SSH publickey/password logins, single and double user password typos (`TC-01`), single-digit space-padded syslog dates (`Nov  4`), an isolated typo on an invalid username (`TC-07`), and benign daemon/session lines.
- **Record Classification Breakdown:**
  - **Valid (`9` lines):**
    - `SUCCESS` (`5` lines): Lines `1`, `5`, `6`, `8`, `11`
    - `FAILURE` (`4` lines): Line `4` (`app_user`), Line `7` (`invalid user lab_opertor`, `is_invalid_user=True`), Lines `9–10` (`db_maint`, 2 failures)
  - **Malformed (`0` lines):** None
  - **Ignored (`3` lines):** Line `2` (`sshd` `pam_unix` session opened), Line `3` (`CRON`), Line `12` (`systemd`)
- **Scenario Coverage & Expected Detection Outcomes (`5 failures / 5 min`):**
  - **`TC-01` (Single failed login):** Line `4` (`(192.0.2.21, app_user)` = `1` failure) and Line `7` (`(192.0.2.44, lab_opertor)` = `1` failure), plus Lines `9–10` (`(192.0.2.55, db_maint)` = `2` failures) all remain below threshold `5` → **`0` Threshold Breach Alerts, `0` Sequence Alerts**.
  - **`TC-07` (Invalid username extraction):** Line `7` extracts `username = "lab_opertor"`, `source_ip = "192.0.2.44"`, `result = "FAILURE"`, `is_invalid_user = True`.

---

### 3.2 `ssh_bruteforce_seq.log` (30 Lines)
- **Purpose:** Clean, noise-free validation of both mandatory detection rules, rolling time-window boundaries, `(source_ip, username)` grouping isolation, `invalid user` extraction, and multi-profile Threshold Sensitivity Analysis (`TC-02`, `TC-03`, `TC-04`, `TC-06`, `TC-07`, `TC-08`, `TC-09`).
- **Record Classification Breakdown:**
  - **Valid (`30` lines):** `28 FAILURE` (including `9` with `is_invalid_user=True` on Lines `1–6` and `27–29`), `2 SUCCESS` (Lines `17`, `30`).
  - **Malformed (`0` lines):** None.
  - **Ignored (`0` lines):** None.
- **Block-by-Block Scenario Mapping & Expected Outcomes (`5 failures / 5 min`):**

| Lines | Scenario ID(s) | `(source_ip, username)` | Activity Pattern | Expected Outcome at Baseline (`5 / 5m`) | Supporting Line References |
|---|---|---|---|---|---|
| `1–6` | `TC-02`, `TC-07` | `("198.51.100.10", "legacy_admin")` (`is_invalid_user=True`) | `6` failed attempts within `50s` (`09:00:10`–`09:01:00`) | **1 Threshold Breach Alert** (count = `6 >= 5`); `0` Sequence Alerts | Lines `1, 2, 3, 4, 5, 6` |
| `7–11` | `TC-03` | `("198.51.100.20", "app_user")` | `5` failed attempts spaced `3 min` apart (`09:20:00`–`09:32:00`; max `2` inside any `5m` window) | **No Alert** (`0` Threshold, `0` Sequence) | Evaluated across Lines `7–11` |
| `12–17` | `TC-02`, `TC-04` | `("203.0.113.40", "deploy_bot")` | `5` failed attempts (`10:00:05`–`10:00:25`) followed by `1` `Accepted password` (`10:00:45`, `40s` span) | **1 Threshold Breach Alert** (count = `5`) **AND 1 Higher-Priority Sequence Alert** | Threshold: Lines `12–16`; Sequence: Lines `12, 13, 14, 15, 16, 17` |
| `18–23` | `TC-06` | `("198.51.100.31", "db_maint")` & `("198.51.100.32", "db_maint")` | `3` failures from `.31` (Lines `18–20`) + `3` failures from `.32` (Lines `21–23`) within `25s` | **No Alert** at threshold `5` (grouped separately as `3` and `3`, not combined into `6`) | Lines `18–20` vs. Lines `21–23` |
| `24–29` | `TC-08`, `TC-07` | `("203.0.113.70", "audit_reader")` & `("203.0.113.70", "test_account")` | Single IP `.70` with `3` failures for `audit_reader` (Lines `24–26`) + `3` failures for `invalid user test_account` (Lines `27–29`) | **No Alert** at threshold `5` (grouped separately by username as `3` and `3`) | Lines `24–26` vs. Lines `27–29` |
| `30` | `TC-01` | `("192.0.2.80", "backup_svc")` | Standalone `Accepted publickey` at `10:45:00` | **No Alert** | Line `30` |

---

### 3.3 `ssh_malformed_edge.log` (15 Lines)
- **Purpose:** Verify parser fault tolerance, exact line-number tracking, and clean separation of `Valid`, `Malformed`, and `Ignored` records (`TC-05`).
- **Line-by-Line Ground Truth:**
  - **Valid (`3` lines):**
    - Line `1`: `SUCCESS` (`backup_svc` from `192.0.2.10` at `2026-11-15 11:00:00`)
    - Line `8`: `FAILURE` (`app_user` from `198.51.100.50` at `2026-11-15 11:07:00`)
    - Line `15`: `SUCCESS` (`lab_operator` from `192.0.2.44` at `2026-11-15 11:15:00`)
  - **Malformed (`7` lines — must be reported as `ParseIssue` without crashing):**
    - Line `2`: Impossible calendar date (`Feb 30 11:01:00`)
    - Line `3`: Invalid 24-hour clock time (`Nov 15 25:61:00`)
    - Line `5`: Truncated `sshd` authentication record missing `from <source_ip>` (`Failed password for app_user`)
    - Line `7`: Out-of-range IPv4 octets (`999.999.999.999`)
    - Line `10`: Missing username token (`Failed password for  from 198.51.100.50...`)
    - Line `12`: Corrupted raw text lacking syslog header (`@@CORRUPTED_LOG_FRAGMENT_NO_HEADER_sshd_Failed_password@@`)
    - Line `14`: Unrecognized month abbreviation (`Xyz 15 11:12:00`)
  - **Ignored (`5` lines — skipped cleanly, not counted as errors):**
    - Line `4`: Empty line
    - Line `6`: `CRON[30110]` unrelated system event
    - Line `9`: Whitespace-only line (`"   "`)
    - Line `11`: `sshd[30121]: Received disconnect...` non-outcome session notice
    - Line `13`: `sudo[30130]` unrelated system event
- **Expected Detection Outcomes (`5 failures / 5 min`):** **`0` Threshold Breach Alerts, `0` Sequence Alerts** (only `1` valid failure on Line `8`).

---

### 3.4 `ssh_mixed_realistic.log` (40 Lines)
- **Purpose:** Comprehensive end-to-end offline educational dataset combining routine operations, brute-force indicators, post-failure login success, borderline sensitivity bursts, non-SSH daemon logs, and mid-stream malformed lines (`TC-01` through `TC-10`).
- **Record Classification Breakdown:**
  - **Valid (`29` lines):**
    - `SUCCESS` (`6` lines): Lines `1, 5, 22, 34, 38, 40`
    - `FAILURE` (`23` lines): Line `4` (`1`), Lines `7–13` (`7`, `invalid user guest_temp`), Lines `17–20` (`4`, `audit_reader`), Lines `23–27` (`5`, `db_maint` spaced `4m` apart), Lines `28–32` (`5`, `app_user`), Line `36` (`1`, `invalid user old_ftp`)
    - Total `is_invalid_user=True` valid records: **`8`** (Lines `7–13` and Line `36`)
  - **Malformed (`3` lines):**
    - Line `15`: Truncated `sshd` failure (`Failed password for`)
    - Line `16`: Invalid IPv4 address (`256.300.1.1`)
    - Line `33`: Invalid clock minute (`10:99:00`) embedded mid-sequence between Line `32` (`10:05:50`) and Line `34` (`10:06:05`)
  - **Ignored (`8` lines):**
    - Lines `2, 35` (`sshd` `pam_unix` session opened)
    - Line `3` (`CRON`)
    - Line `6` (empty line)
    - Lines `14, 37` (`sshd` disconnect notices)
    - Line `21` (`systemd`)
    - Line `39` (`sudo`)
- **Expected Detection Outcomes at Baseline (`5 failures / 5 min`):**
  1. **Threshold Breach Alert #1:** `("198.51.100.88", "guest_temp")` — `7` failures within `36s` (`08:30:02`–`08:30:38`), supporting Lines `7, 8, 9, 10, 11, 12, 13`.
  2. **Threshold Breach Alert #2:** `("203.0.113.90", "app_user")` — `5` valid failures within `40s` (`10:05:10`–`10:05:50`), supporting Lines `28, 29, 30, 31, 32` *(Line `33` is isolated as `Malformed` and does not disrupt the burst)*.
  3. **Higher-Priority Sequence Alert #1:** `("203.0.113.90", "app_user")` — `Accepted password` on Line `34` (`10:06:05`) following `5` valid failures within `55s`, supporting Lines `28, 29, 30, 31, 32, 34`.
  - *(Non-triggering activity at baseline `5 / 5m`: Line `4` single typo = `1`; Lines `17–20` borderline burst = `4 < 5`; Lines `23–27` `4-minute` spacing = max `2` in any `5m` window; Line `36` single typo = `1`.)*

---

## 4. Expected Threshold Sensitivity Analysis Ground Truth (`TC-09`)

Evaluating identical parsed datasets across three standard `(failure_threshold, window_minutes)` profiles yields the following deterministic alert counts:

| Dataset | Profile | `(Threshold, Window)` | Expected Threshold Alerts | Expected Sequence Alerts | Expected Total Alerts | Key Analytical Difference |
|---|---|---|---:|---:|---:|---|
| `ssh_bruteforce_seq.log` | **Strict** | `(3, 5 min)` | **6** | **1** | **7** | Also flags the four `3-failure` groups in Blocks D & E (Lines `18–20`, `21–23`, `24–26`, `27–29`). |
| `ssh_bruteforce_seq.log` | **Baseline** | `(5, 5 min)` | **2** | **1** | **3** | Flags only Block A (`6` fails) and Block C (`5` fails + `1` success). |
| `ssh_bruteforce_seq.log` | **Relaxed** | `(8, 5 min)` | **0** | **0** | **0** | Misses both the `6-failure` and `5-failure + success` sequences (missed detections). |
| `ssh_mixed_realistic.log` | **Strict** | `(3, 5 min)` | **3** | **1** | **4** | Also flags the borderline `4-failure` burst on `audit_reader` (Lines `17–20`). |
| `ssh_mixed_realistic.log` | **Baseline** | `(5, 5 min)` | **2** | **1** | **3** | Flags `guest_temp` (`7` fails) and `app_user` (`5` fails + `1` success). |
| `ssh_mixed_realistic.log` | **Relaxed** | `(8, 5 min)` | **0** | **0** | **0** | Misses all suspicious bursts in the dataset (`max burst = 7 < 8`). |
| `ssh_mixed_realistic.log` | **Wide Window** | `(3, 10 min)` | **4** | **1** | **5** | Additionally flags `db_maint` spaced `4m` apart (`3` failures inside `8m` span on Lines `23–25` / `24–26` / `25–27`). |

---

## 5. Mandatory Test Case (`TC-01` – `TC-10`) Ground-Truth Mapping

| Test ID | Scenario | Primary Fixture & Supporting Lines | Expected Ground-Truth Outcome |
|---|---|---|---|
| **TC-01** | Single failed login | `ssh_benign_only.log` (Line `4`, Line `7`); `ssh_mixed_realistic.log` (Line `4`, Line `36`) | `0` alerts triggered. |
| **TC-02** | Repeated failures in window | `ssh_bruteforce_seq.log` (Lines `1–6`, Lines `12–16`); `ssh_mixed_realistic.log` (Lines `7–13`, Lines `28–32`) | Threshold Breach Alert triggered with exact supporting lines attached. |
| **TC-03** | Failures outside window | `ssh_bruteforce_seq.log` (Lines `7–11`); `ssh_mixed_realistic.log` (Lines `23–27`) | `0` alerts at `5 / 5m` (max `2` failures in any `5-minute` rolling window). |
| **TC-04** | Success after repeated failures | `ssh_bruteforce_seq.log` (Lines `12–17`); `ssh_mixed_realistic.log` (Lines `28–32, 34`) | Higher-Priority Sequence Alert triggered containing all `5` failed lines + `1` accepted line (`6` lines total). |
| **TC-05** | Malformed log lines | `ssh_malformed_edge.log` (Lines `2, 3, 5, 7, 10, 12, 14` malformed; `4, 6, 9, 11, 13` ignored; `1, 8, 15` valid) | Zero crashes; `7` malformed issues reported with exact line numbers; `5` lines ignored; `3` valid events parsed. |
| **TC-06** | Separate source IP grouping | `ssh_bruteforce_seq.log` (Lines `18–20` `.31` vs. Lines `21–23` `.32` targeting `db_maint`) | Grouped independently (`3` and `3`); `0` alerts at threshold `5`. |
| **TC-07** | Invalid username extraction | `ssh_benign_only.log` (Line `7`); `ssh_bruteforce_seq.log` (Lines `1–6`, `27–29`); `ssh_mixed_realistic.log` (Lines `7–13`, `36`) | Extracts target username (`lab_opertor`, `legacy_admin`, `test_account`, `guest_temp`, `old_ftp`) with `is_invalid_user=True` and `result="FAILURE"`. |
| **TC-08** | Separate username grouping | `ssh_bruteforce_seq.log` (Lines `24–26` `audit_reader` vs. Lines `27–29` `test_account` from `203.0.113.70`) | Grouped independently (`3` and `3`); `0` alerts at threshold `5`. |
| **TC-09** | Threshold sensitivity comparison | `ssh_bruteforce_seq.log` (`7 → 3 → 0` alerts) & `ssh_mixed_realistic.log` (`4 → 3 → 0` alerts across `(3,5m)`, `(5,5m)`, `(8,5m)`) | Deterministic alert counts matching Section 4 table. |
| **TC-10** | CSV export integrity | Alerts generated from `ssh_bruteforce_seq.log` or `ssh_mixed_realistic.log` (`3` total alerts at `5 / 5m`) | Exported CSV contains `3` alert rows with matching metadata, explanations, and supporting line numbers. |
