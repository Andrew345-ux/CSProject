# Data Dictionary — SSH Sentinel (Project P6)

**Project:** P6 — SSH Authentication Log Brute-Force Detector (`SSH Sentinel`)  
**Current Status:** Stage 1 Provisional Specification (Pending Instructor Dataset Review)  

> [!IMPORTANT]
> **Pending Instructor Approval Notice:**  
> The official instructor-provided SSH authentication log dataset is **not yet available**, and `data/approved_samples/` remains intentionally unmodified (`.gitkeep` only). The log syntax, field extraction rules, and synthetic fixtures documented here represent a **provisional standard Linux OpenSSH (`sshd`) format** created strictly for offline development preparation. Before final validation, reporting, and live demonstration, this provisional format **must be reviewed and reconciled against the exact instructor-supplied log format**.

---

## 1. Dataset Purpose and Provenance

- **Purpose:** Provide deterministic, offline input specifications and test fixtures for developing and validating SSH Sentinel's log parser, rolling-window failure threshold detector, `success-after-repeated-failures` sequence detector, Threshold Sensitivity Analysis engine, and CSV exporter.
- **Provenance:** All records in `data/synthetic/` are **100% fictional, manually authored offline text fixtures**.
  - **Zero Network or Attack Activity:** No records were produced by running SSH clients, performing login attempts, executing password-guessing utilities, or scanning networks.
  - **Safe Documentation-Reserved IP Addresses Only:** Every valid IP address in `data/synthetic/` belongs exclusively to IETF **RFC 5737** documentation-reserved IPv4 blocks:
    - `192.0.2.0/24` (`TEST-NET-1`)
    - `198.51.100.0/24` (`TEST-NET-2`)
    - `203.0.113.0/24` (`TEST-NET-3`)
    *(Intentional out-of-range strings such as `999.999.999.999` and `256.300.1.1` appear solely inside negative malformed-input test records.)*
  - **Fictional Role-Based Usernames Only:** Uses synthetic functional identifiers (`app_user`, `backup_svc`, `deploy_bot`, `db_maint`, `lab_operator`, `audit_reader`, `legacy_admin`, `guest_temp`, `test_account`, `old_ftp`, `lab_opertor`) and fictional hostname `lab-ssh-01`—containing zero personal, student, staff, or institutional data.

---

## 2. Provisional Linux Authentication Log Format

The provisional input format follows traditional **RFC 3164 BSD Syslog** formatting produced by OpenSSH (`sshd`) on Linux distributions (such as `/var/log/auth.log` on Debian/Ubuntu):

```text
<Mmm> <dd> <HH:MM:SS> <hostname> sshd[<pid>]: <authentication_message>
```

### Header Components
- `<Mmm>`: Three-letter English month abbreviation (`Jan`–`Dec`).
- `<dd>`: Day of month (`1`–`31`). Single-digit days may be space-padded with two spaces after the month (e.g., `Nov  4 08:00:10`) or written as two digits (`Nov 14 09:00:10`).
- `<HH:MM:SS>`: 24-hour local clock time (`00:00:00`–`23:59:59`).
- `<hostname>`: Originating host token (e.g., `lab-ssh-01`).
- `sshd[<pid>]:`: OpenSSH daemon process tag and numeric process ID.

---

## 3. Supported Authentication Event Categories

Only `sshd` records expressing an explicit **authentication failure** or **authentication success** outcome (with a valid TCP port `1..65535` and valid IP address) are extracted as `ParsedSSHEvent` records:

| Category | Provisional Message Pattern | Normalized `result` | `is_invalid_user` |
|---|---|---|---|
| **1. Failed Login (Existing User)** | `Failed password for <username> from <source_ip> port <port> ssh2` | `"FAILURE"` | `False` |
| **2. Failed Login (Invalid / Non-Existent User)** | `Failed password for invalid user <username> from <source_ip> port <port> ssh2` | `"FAILURE"` | `True` |
| **3. Successful Login** | `Accepted <password\|publickey> for <username> from <source_ip> port <port> ssh2` | `"SUCCESS"` | `False` |

---

## 4. Extracted Event Schema & Data Types

### 4.1 Required Extracted Fields (`Project 6 Section F.2`)

| Field Name | Python Data Type | Source / Normalization Rule | Description |
|---|---|---|---|
| `timestamp` | `datetime.datetime` | Parsed from `<Mmm> <dd> <HH:MM:SS>` + configurable `reference_year` | Chronological event timestamp normalized for rolling time-window arithmetic. |
| `source_ip` | `str` | Extracted after `from` and validated via Python `ipaddress.ip_address()` | Canonical IPv4 (or IPv6, if present in approved logs) address of the client initiating the SSH attempt. |
| `username` | `str` | Token following `for ` (or following `for invalid user `) | Target account name attempted during authentication (never `"invalid"` or `"user"` when `invalid user` prefix is present). |
| `result` | `str` | `"FAILURE"` for `Failed password`; `"SUCCESS"` for `Accepted password` / `Accepted publickey` | Normalized authentication outcome used by threshold and sequence detectors. |

### 4.2 Supporting Evidence & Context Fields (`Project 6 Sections F.5 & G.3`)

| Field Name | Python Data Type | Source / Normalization Rule | Description |
|---|---|---|---|
| `line_number` | `int` | 1-based file line counter (`1, 2, ...`) | Exact line position in the source log file for verifiable evidence drill-down and CSV export traceability. |
| `raw_line` | `str` | Original line text (trailing newline `\r\n`/`\n` stripped, content preserved verbatim) | Untouched original log record displayed directly beneath security alerts as supporting evidence. |
| `is_invalid_user` | `bool` | `True` if line matches `Failed password for invalid user <username>`; otherwise `False` | Distinguishes failed login attempts against non-existent accounts from failures against valid accounts. |

---

## 5. Missing-Year Timestamp Assumptions (`Project 6 Section G.4`)

1. **Absence of Calendar Year:** Standard RFC 3164 Linux `auth.log` entries record `Mmm dd HH:MM:SS` without a four-digit year.
2. **Configurable Reference Year Injection:** During normalization, the parser prepends a user-configurable `reference_year` integer (teaching default: `2026`), producing full `datetime.datetime(reference_year, month, day, hour, minute, second)` objects.
3. **Calendar Validity:** Dates are validated strictly against the chosen `reference_year` calendar (for example, `Feb 30` is always rejected as malformed, and `Feb 29` is valid only when `reference_year` is a leap year).
4. **Single-Timezone / Non-Rollover Assumption:** Within a single offline log file lacking timezone offsets or year markers, timestamps are assumed to share the same host local timezone and calendar year unless the future instructor-supplied dataset includes ISO-8601 full dates.

---

## 6. Malformed and Ignored Record Classifications

Every line in an ingested log file is classified into **exactly one** of three mutually exclusive categories (`Total Lines = Valid + Malformed + Ignored`):

### 6.1 Valid Authentication Records (`Valid`)
- Lines from `sshd[<pid>]:` matching one of the three supported authentication event categories in Section 3, containing a valid calendar timestamp, a non-empty `username`, and a valid IP address.

### 6.2 Ignored Records (`Ignored` — Benign Non-Authentication Noise)
Lines that are **not** authentication outcomes and **not** corrupted data; safely skipped from detection and counted transparently in Data Quality metrics:
1. **Empty or Whitespace-Only Lines:** Lines where `line.strip() == ""`.
2. **Unrelated System Daemon Entries:** Valid syslog records emitted by non-`sshd` processes (such as `CRON[...]`, `systemd[...]`, or `sudo[...]`).
3. **Routine `sshd` Non-Outcome Session Messages:** Well-formed `sshd[<pid>]:` operational lines that do not represent an authentication `Failed` or `Accepted` decision—specifically PAM session lifecycle notices (`pam_unix(sshd:session): session opened...` / `session closed...`) and connection teardown notices (`Received disconnect from...`, `Disconnected from...`, `Connection closed by...`).

### 6.3 Malformed Records (`Malformed` — Reported as `ParseIssue`)
Non-empty records that represent corrupted log data or broken `sshd` authentication entries; isolated with `line_number`, `raw_line`, `issue_type` (`MALFORMED_HEADER`, `INVALID_TIMESTAMP`, `INCOMPLETE_AUTH_RECORD`, `INVALID_IP_ADDRESS`, `INVALID_PORT`, or `UNSUPPORTED_SSHD_RECORD`), and diagnostic `reason` in **Tab 4 (Log Explorer & Data Quality)** without crashing the application:
1. **Corrupted Raw Lines:** Non-empty text lacking a recognizable `<Mmm> <dd> <HH:MM:SS> <host> <process>:` syslog structure (e.g., disk/truncation garbage fragments).
2. **Invalid Syslog Timestamps:** Records with unrecognized month names (`Xyz 15`), impossible calendar dates (`Feb 30`), or out-of-range clock values (`25:61:00`, `10:99:00`).
3. **Incomplete / Truncated `sshd` Authentication Entries:** `sshd` lines beginning an authentication outcome (`Failed password...` or `Accepted...`) that omit required tokens such as `username` or `from <source_ip>`.
4. **Invalid Source IP Addresses:** `sshd` authentication entries whose extracted `<source_ip>` token fails `ipaddress.ip_address()` validation (e.g., `999.999.999.999` or `256.300.1.1`).

---

## 7. Provisional Synthetic Fixtures Overview

| File Path | Total Lines | Valid | Malformed | Ignored | Primary Coverage |
|---|---:|---:|---:|---:|---|
| `data/synthetic/ssh_benign_only.log` | 12 | 9 | 0 | 3 | Normal logins, single/double user typos (`TC-01`), space-padded single-digit day (`Nov  4`), benign noise. |
| `data/synthetic/ssh_bruteforce_seq.log` | 30 | 30 | 0 | 0 | Rolling-window threshold breaches (`TC-02`), out-of-window spacing (`TC-03`), post-failure success sequence (`TC-04`), IP/user isolation (`TC-06`, `TC-08`), `invalid user` (`TC-07`), sensitivity profiles (`TC-09`). |
| `data/synthetic/ssh_malformed_edge.log` | 15 | 3 | 7 | 5 | Invalid dates/times, truncated `sshd` lines, invalid IPs, missing usernames, raw corruption, blank lines, non-SSH daemons (`TC-05`). |
| `data/synthetic/ssh_mixed_realistic.log` | 40 | 29 | 3 | 8 | End-to-end realistic SOC dataset combining benign traffic, brute-force burst, borderline 4-failure burst, out-of-window failures, post-failure compromise/recovery sequence, and malformed lines (`TC-01`–`TC-10`). |

---

## 8. Format Limitations & Pending Instructor Reconciliation

1. **Linux Distribution Log Variants:** Red Hat / Rocky Linux (`/var/log/secure`), newer Ubuntu `rsyslog` configurations (RFC 5424 ISO-8601 timestamps such as `2026-11-14T09:00:10.123456+00:00`), or `journalctl` exports may differ from RFC 3164 headers.
2. **Additional OpenSSH Failure Phrasings:** Real environments can also log `Invalid user <user> from <ip> port <port>` (without `Failed password`), `Failed publickey for...`, or `PAM 2 more authentication failures...`. To avoid scope creep prior to seeing the official sample, only the provisional categories in Section 3 are defined now and will be adjusted if the instructor's approved dataset includes additional variants.
3. **Year Rollover & Timezones:** Year-less logs spanning December 31 into January 1 require year-boundary awareness if present in an approved sample.
