#### **UNIVERSITY OF EAST LONDON EUROPEAN UNIVERSITIES IN EGYPT** 

# **CYBEROPS CODING & DASHBOARD PROJECT BRIEF** 

_Practical software-development projects for Year Two Cybersecurity students_ 

Student project specifications 

Year Two Cybersecurity students 

University of East London | European Universities in Egypt 

**Student project brief | November 2026** 

**CODE FIRST  |  TEST THE WORKING SOFTWARE  |  THEN REPORT WHAT WAS ACTUALLY BUILT** 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

## **Executive Summary** 

This project brief presents the project ideas in the supplied Applied Cybersecurity Project Proposals document for second-year Cybersecurity students studying within the CyberOps course context. The defining requirement is that every selected project must produce a working software product: a coded Python application, web application or interactive dashboard. A theoretical investigation, written analysis, static presentation or report alone is not an acceptable project outcome. 

Seven original project themes are retained and converted into practical software-development assignments. The Critical-Service Cyber Readiness Sprint is excluded as a standalone project because its original scope is primarily asset prioritisation, risk discussion and management recommendations rather than a coded product. Three additional coding-focused projects are included to broaden coverage of host-event analysis, network-flow monitoring and evidence correlation. 

Every project has two compulsory deliverables: (1) a functional application/dashboard developed by students and (2) a technical report explaining concept, requirements, design, code structure, detection logic, testing, results, limitations and individual contributions. Maximum team size: five students. 

##### **Implementation-first delivery sequence** 

For every selected project, students must first design and implement the coded application or dashboard, then test and validate it, and only after that write the technical report. The report must describe the actual design, code, features, screenshots, test evidence, results and limitations of the completed work—not a proposed or imagined product. 

## **1. Core principle: from concept to working software** 

1. Identify a realistic defensive cybersecurity problem relevant to security operations. 

2. Define a software solution that addresses the problem. It must be a program or interactive dashboard, not only a report. 

3. Specify input data, processing logic and expected outputs. 

4. Design and implement parsing, analysis, detection rules or workflow functions in code. 

5. Build an interface or dashboard that lets a user operate the software and understand its results. 

6. Test with normal, suspicious, invalid and edge-case data. 

7. Document the actual implementation and demonstrate the running application. 

**Non-negotiable acceptance rule: The team must run the software, demonstrate mandatory features, explain its code and provide test evidence.** 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 2 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 



## **2. Project Portfolio at a Glance** 

Every option below requires students to design and implement a working software product in code—a runnable application or interactive dashboard—and then submit a technical report documenting the actual implementation and test results. Select a project title to jump to its full specification. 

|**Project (click for full specification)**|**Brief description**|**Required coded deliverable**|
|---|---|---|
|SOC Alert Triage and Incident Case Manager|A local alert-management tool for importing, triaging, prioritising, and grouping<br>synthetic SOC alerts into incident cases.|**Working coded application/dashboard +**<br>**technical report**|
|Ransomware Behaviour Indicator Detector|An offline detector that analyses simulated endpoint activity for explainable<br>ransomware-like behaviour indicators.|**Working coded application/dashboard +**<br>**technical report**|
|Digital Payments Suspicious Activity Detector|A rule-based monitor linking synthetic login and transaction records to flag suspicious<br>account activity for analyst review.|**Working coded application/dashboard +**<br>**technical report**|
|Offline Network Traffic and Intrusion Indicator<br>Analyzer|An offline PCAP/flow analyser that summarises network activity and identifies selected<br>intrusion indicators without scanning live systems.|**Working coded application/dashboard +**<br>**technical report**|
|Mini-SIEM Log Ingestion and Event Correlation<br>Platform|A compact SIEM pipeline that ingests and normalises multiple log sources, applies<br>correlation rules, and explains alerts.|**Working coded application/dashboard +**<br>**technical report**|
|SSH Authentication Log Brute-Force Detector|A parser and detector for prepared SSH authentication logs that identifies repeated<br>failures and relevant login sequences.|**Working coded application/dashboard +**<br>**technical report**|
|DNS Threat Indicator Monitoring Tool|An offline DNS tool that matches prepared query logs against local indicators and<br>flags configurable query-frequency patterns.|**Working coded application/dashboard +**<br>**technical report**|
|Windows Security Event Log Analyzer|A Windows event-export analyser for filtering event IDs, interpreting supplied<br>catalogue entries, and building investigation timelines.|**Working coded application/dashboard +**<br>**technical report**|
|Network Flow Anomaly Detector|A flow-record analyser that detects configurable volume, destination-diversity, or<br>port/protocol anomalies in synthetic NetFlow-style data.|**Working coded application/dashboard +**<br>**technical report**|
|IOC Correlation and Incident Evidence Tracker|An offline evidence tool that correlates local indicators with prepared records and<br>preserves traceable incident evidence.|**Working coded application/dashboard +**<br>**technical report**|



CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 3 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

## **3. Common requirements for every project** 

##### **3.1 Software implementation** 

- Students must write and submit source code implementing the main functionality. 

- The product may be a command-line tool, desktop utility, web application or interactive dashboard. 

- A dashboard must load/process data, apply logic and display results generated by student code. A static mock-up does not qualify. 

- Python is recommended. Streamlit or Flask may provide the interface; Pandas may support data processing; SQLite may provide local storage. 

- Students must explain the libraries used and identify the code they personally implemented. 

##### **3.2 Technical report** 

- Project concept, problem statement, objectives, scope and limitations. 

- Functional and non-functional requirements. 

- System architecture and workflow diagram. 

- Input data description and data dictionary. 

- Technology stack and development environment. 

- Explanation of modules, functions, algorithms and detection rules. 

- Database design where applicable. 

- Actual application screenshots and explanation of features. 

- Testing plan, test cases, expected and actual results. 

- False positives, missed detections and technical limitations. 

- Individual contribution statement and references. 

##### **3.3 Safety and ethical boundaries** 

- Use synthetic datasets, instructor-provided records and approved offline PCAP files only. 

- Do not execute ransomware or malware, attack real accounts, scan networks without explicit written authorisation or contact suspicious domains. 

- Do not use real student, staff, customer, financial or institutional data. 

- Do not deploy automated blocking or remediation on production systems. 

- Treat alerts as indicators requiring analyst review, not conclusive proof of compromise. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 4 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 1. SOC Alert Triage and Incident Case Manager** 

**<mark>Level: Beginner–Intermediate | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

SOC analysts receive alerts from multiple security tools. Some are harmless, some need investigation, and some may relate to one incident. Analysts need a structured way to review alerts, record decisions and maintain investigation notes. 

##### **B. Software product to be built** 

Build a local web/desktop application that imports prepared alerts, displays them, allows classification and prioritisation, groups related alerts into an incident case and exports a case summary. It must process data and save analyst decisions. 

##### **C. Input data and operating conditions** 

Use synthetic CSV/JSON alerts with alert_id, timestamp, source, username, host, source_ip, event_type, description and severity_hint. No connection to real security systems. 

##### **D. CyberOps relevance** 

Security monitoring, alert interpretation, triage, false-positive awareness, incident documentation and response workflow. 

##### **E. Suggested technology stack** 

Python; Streamlit or Flask; Pandas; SQLite; CSV/JSON. 

##### **F. Mandatory functional requirements** 

- Import and validate alert files. 

- Display alerts in a searchable/filterable table. 

- Classify as True Positive, False Positive or Needs Review. 

- Update severity and investigation status. 

- Create cases and associate multiple alerts. 

- Record analyst notes and timestamps. 

- Generate a chronological timeline and export a case report. 

##### **G. Practical student implementation roadmap** 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 5 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

1. Create a Python project and install the selected libraries; create requirements.txt. 

2. Prepare at least 20 synthetic alert records, including routine, suspicious and false-positive examples. 

3. Write a loader that checks required columns and displays a clear error for invalid files. 

4. Normalise timestamps and handle blank optional fields while preserving the original record. 

5. Write and test separate functions for filtering by date, severity, host, user and classification. 

6. Build the alert-list screen and a detail view for each selected alert. 

7. Implement classification, severity, status and analyst notes; save updates in SQLite or another approved local store. 

8. Implement case creation with case ID, title, owner, status and selected alert IDs. 

9. Generate a timeline by sorting alerts and notes; identify records with missing timestamps. 

10. Export a report containing case summary, linked alerts, decisions, notes and next review action. 

11. Run the application from a clean environment using the README instructions. 

##### **H. Minimum test scenarios** 

- Valid file imports and record count is correct. 

- Missing required field produces a clear validation message. 

- Filtering by host returns only matching records. 

- Saved classification remains after restart. 

- A case with three alerts displays a chronological timeline. 

- Exported case details match the application. 

##### **I. Suggested technical team roles** 

- 1: Requirements, application structure and integration. 

- 2: Data import, validation and normalisation. 

- 3: Alert filtering and classification logic. 

- 4: Case management, storage and export. 

- 5: Interface, tests and report integration. 

##### **J. Required deliverables and acceptance criteria** 

- Runnable application and complete source code. 

- Synthetic dataset and data dictionary. 

- Working alert review and case-management features. 

- At least six test cases with actual results. 

- Technical report and live demonstration. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 6 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add dashboard totals by severity and status. 

- Add a transparent, documented case-priority calculation. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 7 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 2. Ransomware Behaviour Indicator Detector** 

**<mark>Level: Intermediate | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

Ransomware may be preceded by unusual endpoint behaviour such as rapid file modifications or repeated extension changes. Students build a defensive detector that analyses simulated endpoint events. No ransomware is created, obtained or executed. 

##### **B. Software product to be built** 

Build a Python program with dashboard that imports simulated endpoint events, groups them by device/time window, applies behaviour rules and displays explainable alerts with supporting records. 

##### **C. Input data and operating conditions** 

Use synthetic CSV/JSON fields: timestamp, host, username, process_name, parent_process, file_path, action, extension_before, extension_after and event_count. 

##### **D. CyberOps relevance** 

Host monitoring, endpoint events, indicators of compromise, event grouping, detection logic, evidence review and incident response. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit; SQLite optional. 

##### **F. Mandatory functional requirements** 

- Import and validate endpoint events. 

- Group events by host and configurable time window. 

- Detect unusually high file-modification volume. 

- Detect repeated extension changes using a supplied test list. 

- Optionally detect process indicators from an instructor-provided synthetic list. 

- Produce transparent severity and show triggered rules. 

- Display affected hosts and timelines. 

- Export an investigation summary. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 8 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **G. Practical student implementation roadmap** 

1. Prepare synthetic normal and suspicious endpoint records plus a separate expected-results sheet. 

2. Define the event schema and validate timestamps, host names, actions and event counts. 

3. Implement grouping by host and a configurable time window, such as five minutes. 

4. Write a rule counting file modifications per group and test it against normal and high-volume activity. 

5. Add a rule for repeated extension changes using a supplied test list; explain that one extension change is not proof of ransomware. 

6. Optionally compare process names/parent-child combinations against an instructor-provided synthetic list. Do not execute processes. 

7. Combine rule outputs into a transparent severity score, not a probability. 

8. Build a dashboard showing device, time range, event count, triggered rules and supporting evidence. 

9. Allow analyst review as confirmed, benign or needs more evidence, with notes. 

10. Export the timeline and findings with detection limitations. 

##### **H. Minimum test scenarios** 

- Normal activity does not trigger high-volume rule. 

- Simulated burst triggers expected rule. 

- Single extension change is not labelled confirmed ransomware. 

- Malformed timestamps do not crash the app. 

- Two hosts are grouped separately. 

- Changing threshold changes results predictably. 

##### **I. Suggested technical team roles** 

- 1: Event schema and synthetic data. 

- 2: Parser and event grouping. 

- 3: Behaviour rules and severity logic. 

- 4: Dashboard and review workflow. 

- 5: Testing, export and documentation. 

##### **J. Required deliverables and acceptance criteria** 

- Offline endpoint-event detector. 

- Documented rules, thresholds and sample data. 

- Evidence for normal and suspicious test outcomes. 

- Report explaining false positives and limitations. 

- Demonstration using synthetic records only. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 9 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Compare thresholds and discuss false positives/missed events. 

- Add a device comparison view. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 10 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 3. Digital Payments Suspicious Activity Detector** 

**<mark>Level: Intermediate | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

Fictional digital-wallet/e-commerce services may experience account misuse. Repeated failed logins, a new device and an unusual transaction may justify investigation. Students build a rule-based monitor using synthetic records. 

##### **B. Software product to be built** 

Build a Python application/dashboard that imports authentication and transaction files, links events using fictional account IDs, applies rules and creates reviewable alerts with explanations. 

##### **C. Input data and operating conditions** 

Two synthetic datasets with account_id, timestamp, login_result, source_ip, device_id, transaction_id, amount, merchant_category and transaction_status. No real payment data. 

##### **D. CyberOps relevance** 

Authentication monitoring, account misuse indicators, security event analysis, detection rules, alert validation and false-positive reasoning. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit or Flask; SQLite. 

##### **F. Mandatory functional requirements** 

- Import and validate both datasets. 

- Link records using account ID and time. 

- Detect repeated failed logins followed by success. 

- Detect a transaction from a device outside the supplied known-device list. 

- Configure thresholds/time windows. 

- Display evidence and rule explanation. 

- Allow analyst review and export. 

##### **G. Practical student implementation roadmap** 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 11 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

1. Create synthetic authentication and transaction files with shared fictional account IDs. 

2. Validate columns, timestamps, numeric amounts and duplicate transaction IDs. 

3. Sort events by account and timestamp. 

4. Implement a failed-login counter per account within a configurable time window. 

5. Implement a sequence rule for successful login following repeated failures. 

6. Implement a new-device rule using the supplied known-device list. 

7. Create a rule engine returning matched rule, evidence, severity and explanation. 

8. Build filters for account, date, alert reason and review status. 9. Store analyst decisions and notes locally. 

10. Export a report and test suspicious and harmless unusual activity. 

##### **H. Minimum test scenarios** 

- Repeated failures followed by success trigger the sequence rule. 

- Failures without success are not described as successful compromise. 

- Known device does not trigger new-device rule. 

- New device alone creates review alert, not definitive fraud. 

- Duplicate transaction IDs are detected. 

- Missing account IDs are reported. 

##### **I. Suggested technical team roles** 

- 1: Data design and validation. 

- 2: Authentication sequence detection. 

- 3: Transaction/device rules. 

- 4: Dashboard and analyst review. 

- 5: Testing, export and report. 

##### **J. Required deliverables and acceptance criteria** 

- Working application with synthetic records. 

- At least three documented rules. 

- Explainable alerts and analyst review. 

- Test evidence including false positives. 

- Technical report and demonstration. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 12 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add charts by rule and review outcome. 

- Add a simple account baseline using synthetic historical data. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 13 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 4. Offline Network Traffic and Intrusion Indicator Analyzer** 

**<mark>Level: Intermediate–Advanced | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

Network defenders inspect packet captures and flow records to understand communicating systems, ports, protocols and unusual patterns. Students build an offline analysis program, not a live network scanner. 

##### **B. Software product to be built** 

Build a Python tool that reads instructor-approved PCAP or prepared flow CSV files, extracts/processes connection metadata, calculates traffic summaries and flags selected indicators. Provide a dashboard or generated report. 

##### **C. Input data and operating conditions** 

Offline PCAP supplied by instructor or synthetic flow CSV with timestamp, src_ip, dst_ip, src_port, dst_port, protocol, packet_count and byte_count. 

##### **D. CyberOps relevance** 

Network intrusion analysis, packet/flow interpretation, IPs, ports, protocols, traffic patterns and evidence-based monitoring. 

##### **E. Suggested technology stack** 

Python; Scapy or PyShark; Pandas; Streamlit optional. 

##### **F. Mandatory functional requirements** 

- Load offline PCAP or flow CSV. 

- Extract/read IP addresses, ports, protocols and timestamps. 

- Summarise top talkers, protocols, ports and connection counts. 

- Detect repeated attempts to contact many ports/destinations. 

- Show supporting packets/flow records. 

- Export findings. 

- Handle malformed input safely. 

##### **G. Practical student implementation roadmap** 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 14 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

1. Set up Python and the selected packet library; use supplied offline PCAP only. 

2. Start with flow CSV to verify analysis logic before adding PCAP parsing. 

3. Define a normalised record: timestamp, source/destination IP, source/destination port, protocol, packet count and bytes. 

4. Write a parser and report parse errors. 

5. Implement protocol counts, top source/destination IPs and destination-port frequency. 

6. Implement a rule counting distinct destination ports contacted by one source within a configurable time window. 

7. Implement a second rule for repeated attempts to one destination and port. 

8. Return findings with rule, source, destination, time window, measured value and supporting records. 

9. Build filters for IP, protocol, port and time range. 

10. Export findings and document capture visibility limitations. 

##### **H. Minimum test scenarios** 

- Valid flow data gives correct counts for a manual sample. 

- Synthetic multi-port pattern triggers indicator. 

- Routine traffic stays below threshold. 

- Malformed records are reported. 

- Tool does not initiate connections or scan live systems. 

- Each finding links to supporting records. 

##### **I. Suggested technical team roles** 

- 1: PCAP/flow parser. 

- 2: Traffic statistics. 

- 3: Detection rules. 

- 4: Interface and reporting. 

- 5: Testing and documentation. 

##### **J. Required deliverables and acceptance criteria** 

- Runnable offline traffic-analysis app. 

- Approved sample data and data dictionary. 

- Documented rules and test results. 

- Evidence drill-down and export. 

- Technical report and demonstration. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 15 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add source-to-destination connection graph. 

- Add protocol-specific summaries if supported by sample capture. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 16 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 5. Mini-SIEM Log Ingestion and Event Correlation Platform** 

**<mark>Level: Intermediate–Advanced | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

A SOC receives logs from multiple sources, but individual records may not show the full activity sequence. Students develop a small SIEMstyle pipeline that imports at least two sources, standardises fields, correlates events and generates alerts. 

##### **B. Software product to be built** 

Build a local dashboard with coded ingestion and normalisation, at least two correlation rules, alert explanations and evidence drill-down. A static dashboard template is insufficient. 

##### **C. Input data and operating conditions** 

At least two synthetic sources such as authentication and firewall/DNS logs. Common fields may include timestamp, user/host, source IP and event type. 

##### **D. CyberOps relevance** 

Security monitoring, log analysis, normalisation, event correlation, alert generation, false-positive review and SOC workflow. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit or Flask; SQLite; CSV/JSON. 

##### **F. Mandatory functional requirements** 

- Import at least two log sources. 

- Map fields to a common event schema. 

- Normalise timestamps and selected user/host/IP fields. 

- Implement at least two correlation rules. 

- Display alerts with matched source events and explanations. 

- Provide filters and export. 

- Report data-quality and visibility limitations. 

##### **G. Practical student implementation roadmap** 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 17 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

1. Select two log formats and document fields in a data dictionary. 

2. Create modules for ingestion, normalisation, rules, storage, interface and tests. 

3. Write one loader per source; each returns the same internal event structure. 

4. Normalise field names, timestamps and event categories while preserving original records and source IDs. 

5. Store normalised events in SQLite or process in memory for the first prototype. 

6. Implement Rule 1: repeated failed logins followed by success for the same account/source within a defined window. 

7. Implement Rule 2: associate an authentication event with a related firewall/DNS event using a documented shared field and time window. 

8. Create alert objects with rule ID, severity, matched event IDs, reason and detection time. 

9. Build dashboard showing event volume, alert totals, severity and searchable alerts. 

10. Show original supporting records when an alert is selected. 

11. Test benign and suspicious sequences, record false positives and tune thresholds. 

##### **H. Minimum test scenarios** 

- Both loaders import correct record counts. 

- Normalised events use consistent fields and timestamps. 

- Repeated failures then success trigger Rule 1. 

- Unrelated events outside time window do not trigger it. 

- Every alert displays supporting records. 

- Missing fields/invalid timestamps appear in data-quality summary. 

##### **I. Suggested technical team roles** 

- 1: Architecture and schema. 

- 2: Ingestion and validation. 

- 3: Normalisation and storage. 

- 4: Correlation rules. 

- 5: Dashboard, tests and report. 

##### **J. Required deliverables and acceptance criteria** 

- Working Mini-SIEM with two sources. 

- At least two tested correlation rules. 

- Common schema and data dictionary. 

- Dashboard with evidence drill-down/export. 

- Report with false-positive analysis and limitations. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 18 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add a third source after first two work. 

- Configure thresholds through a safe configuration file. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 19 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 6. SSH Authentication Log Brute-Force Detector** 

**<mark>Level: Beginner | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

Repeated SSH authentication failures may indicate password guessing or ordinary user error. Students write a parser and detector for prepared Linux authentication logs. No SSH login attempts are performed. 

##### **B. Software product to be built** 

Build a Python CLI tool or dashboard that reads local logs, extracts key fields, groups attempts by source and username, applies thresholds and produces alerts with original evidence lines. 

##### **C. Input data and operating conditions** 

Instructor-provided synthetic Linux authentication text files with successful/failed logins, invalid usernames and ordinary mistakes. 

##### **D. CyberOps relevance** 

Host/authentication log analysis, event parsing, monitoring, brute-force indicators, thresholds and false-positive handling. 

##### **E. Suggested technology stack** 

Python; regular expressions; Pandas optional; Streamlit optional. 

##### **F. Mandatory functional requirements** 

- Parse supplied log format. 

- Extract timestamp, source IP, username and result. 

- Count failures by source/user within configurable window. 

- Detect threshold breaches and success after repeated failures. 

- Show original lines supporting alerts. 

- Export CSV summary. 

##### **G. Practical student implementation roadmap** 

1. Obtain the exact instructor-provided log format; formats can differ across Linux distributions. 

2. Create a parser returning a structured record or parse-error result for each line. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 20 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

3. Extract timestamp, source IP, username and success/failure from the approved sample. 

4. Normalise timestamps and document assumptions if the year is absent. 

5. Group failed attempts by source and username within a configurable window. 

6. Implement a configurable threshold, such as failures within five minutes; explain it is a teaching value, not a universal standard. 

7. Implement a sequence check for success after repeated failures. 

8. Display alerts with original lines and plain-language explanations. 

9. Add CLI options or a small interface to select file and threshold. 

10. Export summary and test normal login, repeated failures, invalid users and malformed lines. 

##### **H. Minimum test scenarios** 

- One failure does not trigger threshold. 

- Repeated failures within window trigger alert. 

- Failures outside window are evaluated separately. 

- Success after repeated failures creates higher-priority review alert. 

- Malformed lines are reported. 

- Two source IPs are grouped separately. 

##### **I. Suggested technical team roles** 

- 1: Log parser. 

- 2: Grouping and threshold logic. 

- 3: Sequence detection. 

- 4: CLI/dashboard interface. 

- 5: Tests and report. 

##### **J. Required deliverables and acceptance criteria** 

- Runnable detector. 

- Documented parser and input format. 

- Configurable threshold and explainable alerts. 

- Test evidence and report. 

- Demonstration using supplied logs only. 

##### **Optional extension after core requirements work** 

- Compare thresholds and discuss missed events versus false alarms. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 21 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 7. DNS Threat Indicator Monitoring Tool** 

**<mark>Level: Beginner–Intermediate | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

DNS query logs may reveal repeated lookups, unusual patterns and queries matching known indicators. Students develop an offline tool that compares prepared DNS logs against a local indicator list. It must not contact domains or download live blocklists. 

##### **B. Software product to be built** 

Build a Python application/dashboard importing DNS logs and a local indicator file, normalising domains, performing documented matching and frequency checks, and displaying findings with evidence. 

##### **C. Input data and operating conditions** 

Synthetic DNS logs: timestamp, client_ip, queried_domain, query_type, response_code; local CSV indicator list with instructor-approved test indicators. 

##### **D. CyberOps relevance** 

DNS monitoring, security logs, threat indicators, matching logic, false-positive checks and escalation. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit; SQLite optional. 

##### **F. Mandatory functional requirements** 

- Import and validate DNS logs and indicators. 

- Normalise domain names. 

- Perform exact and optional domain-boundary-aware suffix matching. 

- Detect frequent queries with configurable thresholds. 

- Show matched value and supporting event. 

- Allow analyst review and export. 

- Operate offline. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 22 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **G. Practical student implementation roadmap** 

1. Prepare synthetic DNS CSV and local indicator CSV with benign examples and fictional test indicators. 

2. Write loaders and validate required fields. 

3. Normalise domains: lowercase, trim whitespace and remove trailing dot where appropriate. 

4. Implement exact matching. 

5. If adding suffix matching, respect domain boundaries and avoid substring matching. 

6. Implement query-frequency rule per client/domain/time window. 

7. Create findings with domain, client IP, timestamp, indicator and matching method. 

8. Build filters for client, domain, match status and response code. 

9. Add analyst review and CSV export. 

10. Test exact, suffix, near-match and malformed values; verify no external network requests. 

##### **H. Minimum test scenarios** 

- Exact indicator match is identified. 

- Benign domain is not matched merely due to similar substring. 

- Subdomain matches suffix only when domain-boundary rule allows it. 

- Repeated queries trigger configured rule. 

- Domain case is normalised consistently. 

- Empty/malformed indicator file gives clear error. 

##### **I. Suggested technical team roles** 

- 1: DNS ingestion. 

- 2: Domain normalisation/matching. 

- 3: Frequency detection. 

- 4: Dashboard/export. 

- 5: QA and report. 

##### **J. Required deliverables and acceptance criteria** 

- Offline DNS monitoring app. 

- Sample data and data dictionary. 

- Documented matching/frequency rules. 

- Test evidence and offline-operation verification. 

- Technical report and demo. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 23 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add configurable allowlist. 

- Add query-frequency chart. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 24 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 8. Windows Security Event Log Analyzer** 

**Level: Beginner–Intermediate | New proposal | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report** 

##### **A. Concept and cybersecurity problem** 

Windows event records help analysts review authentication and selected account activity on a host. Students gain practical host-monitoring experience using prepared event exports without accessing real university computers. 

##### **B. Software product to be built** 

Build a Python program/dashboard importing instructor-provided Windows event CSV exports, filtering selected IDs, mapping them to an instructor-provided catalogue, identifying simple patterns and creating a searchable investigation timeline. 

##### **C. Input data and operating conditions** 

Synthetic Windows event CSV: timestamp, event_id, computer, account, logon_type, source_ip where available, event_message. 

##### **D. CyberOps relevance** 

Host monitoring, operating-system event analysis, authentication activity, event interpretation and evidence-based investigation. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit optional; SQLite optional. 

##### **F. Mandatory functional requirements** 

- Import and validate event exports. 

- Filter by event ID, account, computer and time range. 

- Use supplied catalogue to explain selected IDs. 

- Identify repeated failed logons using configurable threshold. 

- Display timeline by computer/account. 

- Export filtered events and findings. 

##### **G. Practical student implementation roadmap** 

1. Use instructor-provided CSV exports rather than collecting live Windows event channels. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 25 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

2. Inspect sample and document required/optional columns. 

3. Build loader with validation and parse-error report. 

4. Create event catalogue using only IDs/explanations supplied or verified by instructor; do not guess unknown meanings. 

5. Implement filters for ID, computer, account and time. 

6. Implement failed-logon counter by account/computer within configurable interval. 

7. Create timeline showing original message and simplified interpretation. 

8. Add search by account or computer. 

9. Export filtered records and summary. 

10. Test known/unknown IDs, missing accounts and invalid timestamps. 

##### **H. Minimum test scenarios** 

- Known IDs display supplied explanation. 

- Unknown IDs remain visible and labelled unknown. 

- Filters return correct subset. 

- Repeated failures trigger threshold. 

- Malformed timestamps are reported. 

- Export retains original ID and message. 

##### **I. Suggested technical team roles** 

- 1: Import/validation. 

- 2: Event catalogue. 

- 3: Filters/detection. 

- 4: Timeline/dashboard. 

- 5: QA/report. 

##### **J. Required deliverables and acceptance criteria** 

- Working Windows event CSV analyzer. 

- Event catalogue and sample data. 

- Filters, timeline and export. 

- Test cases including unknown IDs. 

- Technical report and demonstration. 

##### **Optional extension after core requirements work** 

- Compare two synthetic computers. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 26 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

- Add event-sequence rule using only supplied event types. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 27 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 9. Network Flow Anomaly Detector** 

**<mark>Level: Intermediate | New proposal | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

Flow records summarise communications between endpoints. Students build a tool identifying unusual traffic volumes, repeated destinations or unexpected port/protocol patterns using synthetic NetFlow-style records. This differs from packet-level PCAP inspection. 

##### **B. Software product to be built** 

Build a Python application/dashboard importing flow records, calculating simple baselines and flagging configurable anomalies. Each alert shows measured value, threshold and supporting records. 

##### **C. Input data and operating conditions** 

Synthetic CSV: timestamp, src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets and duration. 

##### **D. CyberOps relevance** 

Network monitoring, flow analysis, endpoint relationships, ports, protocols, baselines and anomaly investigation. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit or Flask; SQLite optional. 

##### **F. Mandatory functional requirements** 

- Load and validate flow records. 

- Summarise traffic by host, destination, protocol and time window. 

- Implement at least two configurable anomaly rules. 

- Show supporting flow records. 

- Allow threshold changes and compare results. 

- Export anomaly report. 

##### **G. Practical student implementation roadmap** 

1. Prepare synthetic routine and unusual flow records. 

2. Validate timestamps, IP-like fields, numeric ports, packets, bytes and duration. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 28 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

3. Group records by source, destination, protocol and time interval. 

4. Calculate simple baseline summaries such as average bytes per host/time interval; explain limitations of small synthetic baselines. 

5. Implement high-volume rule using configurable threshold. 

6. Implement destination-diversity rule for a source contacting many destinations or ports in a time window. 

7. Return findings with measured values, thresholds and supporting records. 

8. Build filters for source, destination, protocol and severity. 

9. Add threshold comparison view. 

10. Test normal/unusual traffic and document false positives. 

##### **H. Minimum test scenarios** 

- Routine traffic remains below threshold. 

- Simulated burst is flagged. 

- High destination diversity triggers rule. 

- Changing threshold changes output predictably. 

- Invalid numeric fields are reported. 

- Every alert links to evidence. 

##### **I. Suggested technical team roles** 

- 1: Flow ingestion/validation. 

- 2: Baseline statistics. 

- 3: Anomaly rules. 

- 4: Dashboard/export. 

- 5: QA/report. 

##### **J. Required deliverables and acceptance criteria** 

- Working flow anomaly detector. 

- Documented configurable rules. 

- Dashboard with evidence drill-down. 

- Tests and threshold comparison. 

- Report explaining baseline limitations. 

##### **Optional extension after core requirements work** 

- Add time-series chart for bytes per source. 

- Add separate thresholds by protocol. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 29 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

### **Project 10. IOC Correlation and Incident Evidence Tracker** 

**<mark>Level: Intermediate | New proposal | Team: 3–5 students | Mandatory outcome: working coded application/dashboard + technical report</mark>** 

##### **A. Concept and cybersecurity problem** 

During an investigation, analysts may check whether known indicators appear in endpoint, authentication or network records. Students create an offline tool matching local indicators against prepared records and preserving traceability to original evidence. 

##### **B. Software product to be built** 

Build a Python application importing local evidence files and an IOC list, performing exact matching on supported fields, linking each match to its source record and allowing analysts to assemble an incident evidence summary. 

##### **C. Input data and operating conditions** 

Synthetic local datasets with IP addresses, domains, hash strings, usernames and timestamps, plus curated IOC list with indicator_type, value and description. 

##### **D. CyberOps relevance** 

Threat indicators, log analysis, evidence correlation, incident investigation, traceability and incident documentation. 

##### **E. Suggested technology stack** 

Python; Pandas; Streamlit or Flask; SQLite. 

##### **F. Mandatory functional requirements** 

- Import multiple local evidence sources and IOC list. 

- Validate indicator types and normalise supported values. 

- Perform exact matching on corresponding fields. 

- Record source file, row/event ID, timestamp and matched field. 

- Create incident records and attach selected evidence. 

- Export evidence table and incident summary. 

- No live enrichment or external service calls. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 30 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **G. Practical student implementation roadmap** 

1. Define supported IOC types such as IP, domain and hash string; limit to fields in supplied files. 

2. Create local IOC CSV with indicator_type, indicator_value, description and source_note. 

3. Prepare synthetic endpoint, authentication and network datasets with stable event IDs. 

4. Write loaders and preserve source name and original row identifier. 

5. Normalise IPs and domains with suitable functions; do not arbitrarily transform hash strings. 

6. Implement exact matching between IOC type and corresponding evidence field; avoid vague substring matching. 

7. Create match record with IOC ID, matched value, source, event ID, timestamp and field name. 

8. Build investigation screen to select matches and attach them to incident ID. 

9. Generate evidence table and timeline while retaining original values. 

10. Export incident summary and test exact/near matches, invalid indicators and duplicates. 

##### **H. Minimum test scenarios** 

- Exact IP/domain match found in correct field. 

- Near-match is not treated as exact match. 

- Each match retains source and event ID. 

- Duplicates handled consistently. 

- Invalid IOC types reported. 

- Export matches selected incident records. 

##### **I. Suggested technical team roles** 

- 1: IOC schema/validation. 

- 2: Evidence import/normalisation. 

- 3: Matching engine. 

- 4: Incident tracker/export. 

- 5: Testing and traceability. 

##### **J. Required deliverables and acceptance criteria** 

- Offline IOC correlation app. 

- Synthetic evidence and IOC list. 

- Traceable matches linked to source records. 

- Incident evidence export and tests. 

- Report explains IOC match is not proof of compromise. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 31 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

##### **Optional extension after core requirements work** 

- Add hash calculation for instructor-provided sample files if approved. 

- Add basic audit trail of application changes. 

## **4. Project selection and avoiding duplication** 

|**Cluster**|**Projects**|**Main practical skill**|
|---|---|---|
|SOC operations and SIEM|1, 5, 6, 8|Alert triage, log ingestion, event correlation and host-event review.|
|Endpoint and incident investigation|2, 8, 10|Endpoint indicators, Windows events and evidence traceability.|
|Network monitoring|4, 7, 9|PCAP inspection, DNS monitoring and flow analysis.|
|Account and transaction monitoring|3, 6|Authentication sequences and suspicious activity rules.|



The programme may offer these ten specifications as a project bank; teams should be assigned according to cohort size, teaching weeks, lab resources and prior programming readiness. Project 4 is packet/PCAP-focused, Project 9 is flow-statistics-focused and Project 5 is multisource log-correlation-focused; they should not be treated as interchangeable. 

## **5. Standard academic report structure for each team** 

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

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 32 OF 33 

**UNIVERSITY OF EAST LONDON  |  EUROPEAN UNIVERSITIES IN EGYPT** 

15. Individual contribution statement. 

16. Conclusion, future improvements and references. 

## **6. Assessment and marking framework** 

|**Component**|**Weight**|**Evidence**|
|---|---|---|
|**Working software implementation**|**25%**|**Application runs; mandatory features work; code is organized and attributable.**|
|**Innovation and contribution**|**15%**|**A meaningful, student-developed code addition or improvement to the project’s core idea, together with**<br>**a verifiable individual technical contribution to design, implementation, testing or integration. The**<br>**enhancement must be functional, demonstrated and documented; all mandatory requirements remain**<br>**required.**|
|**Cybersecurity logic and CyberOps**<br>**understanding**|**30%**|**Correct interpretation of data and justified analysis/detection logic.**|
|**Testing and validation**|**10%**|**Normal, suspicious, invalid and edge-case testing; expected vs actual results.**|
|**Technical documentation**|**15%**|**Architecture, code explanation, screenshots, tests and limitations.**|
|**Demonstration and communication**|**5%**|**Clear demo and explanation of software decisions and limits.**|
|**TOTAL**|**100%**||



**Code-enhancement marks (5 out of 100) are part of the project’s base grade, not extra credit above 100. To earn them, the team must implement and demonstrate a relevant code addition or improvement to the project’s core idea, test it, and document the work. All mandatory project requirements must still be completed.** 

Individual accountability is essential. During the demonstration, each student should explain at least one module/function they implemented and answer a question about its operation or testing. Team marks do not replace evidence of individual learning. 

CYBEROPS STUDENT PROJECT BRIEF  |  YEAR TWO  •  PAGE 33 OF 33 

