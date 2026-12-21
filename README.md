# Security Log Investigation

EdVyro Virtual Cyber Security Internship, project pack *Security Log Investigation*. An evidence-based investigation of three days of synthetic authentication logs from the fictional Vidyanta college portal (16-18 November 2026, IST).

> Fictional practice data. Account IDs and documentation-range addresses only; no real people or systems.

## What was found

| Finding | Confidence |
|---|---|
| **Brute force** on faculty account `fac-214`: 183 attempts in 54 minutes from one hosting-range address using `python-requests` (20 failed, 163 blocked, 0 succeeded). The account lock held. | High |
| **Password spray** from five VPN addresses, 17 Nov 02:05-04:10 IST: 238 accounts tried, one address per account, 31 non-existent names. **3 logins succeeded**: `stu-1188`, `stu-2207`, `fac-227`. | High |
| **`fac-227` and `stu-1188` compromised** (log and the users' own tickets agree): 1,478-row student contact export, an API token `sync-tool` created, a student's recovery phone number changed. | High |
| **Token outlived the password reset**: IT reset `fac-227` on 18 Nov, yet the token read 1,478 student rows from a hosting address 10:41:45 later. | High |
| `stu-2207` probably compromised; `stu-1366` needs verification (login from outside India while a session was open in India). | Medium / Low |
| **False positives explained**: `svc-lms` (approved password rotation CHG-1150), campus Wi-Fi at exam login time (HD-3312), `adm-02` export (CHG-1142). | High |

Most urgent action: **revoke the `sync-tool` token** (a password reset does not revoke it). Full ranked actions are in the report.

## Repository structure

```
README.md
data/
  original/        Source files exactly as supplied + SHA256SUMS.txt (never edited)
  processed/       normalised-events.csv, detection-findings.csv, incident-timeline.csv,
                   affected-accounts.csv, tickets-and-changes-matched.csv, spray-targets.csv
workbook/
  investigation-workbook.xlsx     15 sheets, ~67,000 formulas
report/
  Incident-Investigation-Report.pdf
docs/
  investigation-methodology.md  detection-rules.md  evidence-register.md
  validation-results.md  task-checklist.md  templates/ (official report template)
scripts/
  normalise.py  detect.py  analysis.py  content.py   (analysis)
  investigate.py  build_workbook.py  build_report.py  build_docs.py  validate.py
```

## Workbook sheets
The eight requested sheets: *Executive Summary*, *Original Authentication Logs*, *Normalized Authentication Logs*, *Detection Rules*, *Suspicious Activity Findings*, *Incident Timeline*, *Evidence Register*, *Recommended Response Actions*. Supporting sheets: *Affected Accounts*, *Spray Targets*, *Baseline & Data Quality*, *Tickets & Changes*, *Maps*, *Ref IP Context*, *Ref Accounts*.

- The original rows are stored as text and unchanged; `csv_line` equals the CSV line number.
- *Normalized* is built by formulas that read the original sheet, so every value traces to its source line. Only the duplicate flag and the address-to-network lookup table are script-derived (both are documented in the sheet and cross-checked).
- Counts in the summary, rules, findings and baseline sheets are `COUNTIFS` formulas. Every countable fact in the *Evidence Register* has a live formula and a Match/CHECK result.

## Method in brief
1. Normalise three log formats (time to UTC, account, address, action, outcome, reason); flag 50 duplicates; keep the original.
2. Baseline normal traffic (failure rate 8.2% excluding attackers; 23.0% overall).
3. Seven explainable rules (BF-1, SP-1, SP-2, SA-1, UA-1, UA-2, UA-3) with stated thresholds, windows and limits, tuned and sensitivity-tested.
4. Triage every hit against the change calendar, tickets and network context.
5. Timeline of 28 lines typed Evidence / Assumption / Unknown.

Details: `docs/investigation-methodology.md`, `docs/detection-rules.md`.

## Reproduce
Requirements: Python 3.10+, `pandas openpyxl python-docx matplotlib`, and LibreOffice (to recalculate the workbook and make the PDF).
```
pip install pandas openpyxl python-docx matplotlib
python scripts/investigate.py
python scripts/build_workbook.py
soffice --headless --convert-to xlsx --outdir workbook workbook/investigation-workbook.xlsx   # recalculates formula values (or open in Excel and save)
python scripts/build_report.py
python scripts/validate.py
python scripts/build_docs.py
```
`scripts/validate.py` runs 124 checks (all rows of the workbook against an independent Python implementation, naive re-implementations of every rule, evidence/timeline traceability, PDF vs workbook numbers) and writes `docs/validation-results.md`.

## Notes on the supplied material
- The file `authentication-log-sample.csv` is the 12-row **warm-up** sample. The investigation dataset is `auth-events.csv` (4,071 rows) from the project pack. Both are kept; the sample is used only as a logic test.
- The task description is titled Task 3 in the pack; this project covers that task.
- The report is 12 pages; the template suggests 3-5. It follows the template's sections and adds the extra sections requested for the portfolio version.
- The report cover carries the author's first name only. Edit it before submitting if you prefer something else.

## Limitations (summary)
Three days, three systems, no passwords or session contents; network context is a fictional file, not geolocation; no actor or location is claimed; the contents of the exports and API reads are unknown. See report section 14.
