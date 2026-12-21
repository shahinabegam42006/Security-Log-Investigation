# Investigation methodology

## 1. Principles
- The original files in `data/original/` are never edited. Their SHA-256 checksums are in `data/original/SHA256SUMS.txt` and re-checked by `scripts/validate.py`.
- Everything derived is written to new files (`data/processed/`, the workbook, the report).
- A failed login is not an attack. Every rule hit is checked against the change calendar and the helpdesk tickets before it is called malicious.
- Findings are typed **Evidence** (seen in the data), **Assumption** (a reasoned explanation) or **Unknown** (cannot be told from the data). No actor, country or compromise is claimed beyond what the rows support.

## 2. Inputs
| File | Rows | Use |
|---|---|---|
| `auth-events.csv` | 4,071 (web 2,291, mobile 1,624, SSO 156) | The investigation dataset |
| `accounts.csv` | 1,525 | Role and MFA per account ID |
| `ip-context.csv` | 12 ranges | Network type and location per address |
| `helpdesk-tickets.csv` | 4 | Corroboration (user statements) |
| `change-calendar.csv` | 3 | Approved changes that explain false positives |
| `authentication-log-sample.csv` | 12 | The warm-up sample supplied with the task; used only as a logic test |

## 3. Normalisation (`scripts/normalise.py`, mirrored by formulas in the workbook)
| Field | Raw variants found | Rule |
|---|---|---|
| Time | web ISO UTC `Z`; mobile ISO `+05:30`; SSO `dd/mm/yyyy hh:mm:ss` IST | Convert to UTC; IST = UTC + 5:30 |
| Account | upper case (1,624), padded with spaces (231), `@vidyanta.example` (156) | trim, lower-case, drop the e-mail domain |
| Address | `addr:port` (381), `[IPv6]:port` (107), `client, proxy` lists (119) | first address of a list; remove port and brackets |
| Action | 3 vocabularies | map to one set (`login`, `logout`, `session_refresh`, `account_lock`, ...) |
| Outcome | success/OK/1 etc. (some lower-case) | `success`, `failure`, `blocked` |
| Reason | words and E-codes | one set; mobile `BAD_CREDENTIALS` kept as `bad_credentials_or_unknown` (60 rows) because it cannot separate a wrong password from an unknown account |
| Duplicates | 50 exact copies of an earlier line | flagged (`is_duplicate=1`), excluded from counts, still listed; none involve an attacker address |
| Network context | none in the log | CIDR match to `ip-context.csv`; 0 addresses unmatched |

Account names that are not in `accounts.csv` (31 events) are **kept as typed**: guessed names are evidence.

The spreadsheet derives every normalised value by formula from the original sheet, and the same values are derived independently in Python. `scripts/validate.py` compares all 4,071 rows field by field.

## 4. Baseline
Logins per hour (IST) and the failure rate were computed first, so rules are judged against normal traffic:
overall failure rate 23.0%; excluding the six attacker addresses 8.2%; median 28 logins per hour (90th percentile 45); peak 240 in the 09:00 IST hour on 17 Nov (exam login rush).

## 5. Detection and triage
Rules are in `docs/detection-rules.md`. Each hit is a row of `data/processed/detection-findings.csv` with a triage of *True positive*, *False positive*, *Needs verification* or *Not a hit (screened out)* and the reason. Triage uses only the change calendar, tickets, network context and the rows themselves.

## 6. Timeline
`data/processed/incident-timeline.csv`: 28 lines, oldest first, UTC with IST beside it. Every line is typed Evidence, Assumption or Unknown and cites CSV line numbers or ticket IDs and evidence IDs.

## 7. Reproduce
```
pip install pandas openpyxl python-docx matplotlib
python scripts/investigate.py        # writes data/processed/*.csv
python scripts/build_workbook.py     # writes workbook/investigation-workbook.xlsx (then recalculate, see README)
python scripts/build_report.py       # writes report/Incident-Investigation-Report.pdf (needs LibreOffice)
python scripts/validate.py           # runs all checks, writes docs/validation-results.md
```
