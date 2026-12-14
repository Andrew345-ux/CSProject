# Stage 7 end-to-end results

14 December 2026. Each bundled file was selected separately in local Chrome. Settings were year 2026, five failures and an inclusive five-minute window. The numbers below come from this run. Per-file assertions used the fixture specification and the previously verified incident counts.

| Input | Lines | Valid | Malformed | Ignored | Success | Failure | Invalid-user failures | Threshold | Sequence | Alerts | Incidents |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ssh_benign_only.log | 12 | 9 | 0 | 3 | 5 | 4 | 1 | 0 | 0 | 0 | 0 |
| ssh_bruteforce_seq.log | 30 | 30 | 0 | 0 | 2 | 28 | 9 | 2 | 1 | 3 | 2 |
| ssh_malformed_edge.log | 15 | 3 | 7 | 5 | 2 | 1 | 0 | 0 | 0 | 0 | 0 |
| ssh_mixed_realistic.log | 40 | 29 | 3 | 8 | 6 | 23 | 8 | 2 | 1 | 3 | 2 |
| **Actual total** | 97 | 71 | 10 | 16 | 15 | 56 | 18 | 4 | 2 | 6 | 4 |
| **Expected total** | 97 | 71 | 10 | 16 | 15 | 56 | 18 | 4 | 2 | 6 | 4 |

Chrome checked the six Overview values for each file and downloaded the CSV from its evidence tab. A second pass parsed each downloaded file with csv.DictReader and compared every row and field with its active backend alert, including ordered evidence line numbers. The benign and malformed fixtures downloaded headers only. Both other files downloaded three rows.

Each parsed event and parse issue matched its original numbered line. For all three default profiles on each file, combined alerts matched direct calls to both detectors and every supporting event matched the source text. Sequence evidence was lines 12–17 in the sequence file and lines 28–32 and 34 in the mixed file. Line 33 in the mixed file was malformed.

Source changes cleared the previous view. The regression suite also checked custom settings, uploads, year changes, empty input, malformed input, stale-result clearing and missing labels. All classification counts and ratios displayed N/A in the comparator output for the three files without complete incident labels. See [the full test output](pytest.txt) and [traceability and limitations](traceability.md).
