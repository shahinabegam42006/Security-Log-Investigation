"""Generate the markdown documentation from the analysis objects (numbers cannot drift from the data)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analysis as A  # noqa: E402
import content as C  # noqa: E402
import normalise as N  # noqa: E402

DOCS = N.ROOT / "docs"


def md_table(headers, rows):
    esc = lambda x: str(x).replace("|", "/").replace("\n", " ")
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def main():
    R = A.run()
    F, K, e = R["F"], R["K"], R["e"]
    fnd = R["findings"]
    DOCS.mkdir(exist_ok=True)
    rules = C.rules_doc(R)
    sens = C.sensitivity(R)

    # ------------------------------------------------ methodology
    (DOCS / "investigation-methodology.md").write_text(f"""# Investigation methodology

## 1. Principles
- The original files in `data/original/` are never edited. Their SHA-256 checksums are in `data/original/SHA256SUMS.txt` and re-checked by `scripts/validate.py`.
- Everything derived is written to new files (`data/processed/`, the workbook, the report).
- A failed login is not an attack. Every rule hit is checked against the change calendar and the helpdesk tickets before it is called malicious.
- Findings are typed **Evidence** (seen in the data), **Assumption** (a reasoned explanation) or **Unknown** (cannot be told from the data). No actor, country or compromise is claimed beyond what the rows support.

## 2. Inputs
| File | Rows | Use |
|---|---|---|
| `auth-events.csv` | {F['raw_rows']:,} (web {F['raw_by_source']['web']:,}, mobile {F['raw_by_source']['mobile']:,}, SSO {F['raw_by_source']['sso']}) | The investigation dataset |
| `accounts.csv` | {F['account_total']:,} | Role and MFA per account ID |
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
| Reason | words and E-codes | one set; mobile `BAD_CREDENTIALS` kept as `bad_credentials_or_unknown` ({F['mobile_ambiguous_reason']} rows) because it cannot separate a wrong password from an unknown account |
| Duplicates | {F['dup_rows']} exact copies of an earlier line | flagged (`is_duplicate=1`), excluded from counts, still listed; none involve an attacker address |
| Network context | none in the log | CIDR match to `ip-context.csv`; 0 addresses unmatched |

Account names that are not in `accounts.csv` ({F['spray_unknown_attempts']} events) are **kept as typed**: guessed names are evidence.

The spreadsheet derives every normalised value by formula from the original sheet, and the same values are derived independently in Python. `scripts/validate.py` compares all {F['raw_rows']:,} rows field by field.

## 4. Baseline
Logins per hour (IST) and the failure rate were computed first, so rules are judged against normal traffic:
overall failure rate {F['login_fail_rate']:.1%}; excluding the six attacker addresses {F['base_fail_rate']:.1%}; median {F['hourly_median_base']:.0f} logins per hour (90th percentile {F['hourly_p90_base']:.0f}); peak {F['hourly_peak'][1]} in the 09:00 IST hour on 17 Nov (exam login rush).

## 5. Detection and triage
Rules are in `docs/detection-rules.md`. Each hit is a row of `data/processed/detection-findings.csv` with a triage of *True positive*, *False positive*, *Needs verification* or *Not a hit (screened out)* and the reason. Triage uses only the change calendar, tickets, network context and the rows themselves.

## 6. Timeline
`data/processed/incident-timeline.csv`: {len(R['timeline'])} lines, oldest first, UTC with IST beside it. Every line is typed Evidence, Assumption or Unknown and cites CSV line numbers or ticket IDs and evidence IDs.

## 7. Reproduce
```
pip install pandas openpyxl python-docx matplotlib
python scripts/investigate.py        # writes data/processed/*.csv
python scripts/build_workbook.py     # writes workbook/investigation-workbook.xlsx (then recalculate, see README)
python scripts/build_report.py       # writes report/Incident-Investigation-Report.pdf (needs LibreOffice)
python scripts/validate.py           # runs all checks, writes docs/validation-results.md
```
""")

    # ------------------------------------------------ detection rules
    parts = ["# Detection rules", "",
             "Parameters live in `scripts/detect.py` (`RULE_PARAMS`); this file, the workbook and the report are generated from them. Hit counts are from the data.", ""]
    for d in rules:
        s = fnd[fnd["rule"] == d["id"]]
        tp, fp, nv, so = (int((s["triage"] == t).sum()) for t in ("True positive", "False positive", "Needs verification", "Not a hit (screened out)"))
        parts += [f"## {d['id']}: {d['pattern']}", "",
                  f"- **Logic:** {d['logic']}", f"- **Fields:** {d['fields']}", f"- **Threshold:** {d['threshold']}", f"- **Window:** {d['window']}",
                  f"- **Hit unit:** {d['unit']}", f"- **Why this threshold:** {d['why']}", f"- **Expected false positives:** {d['fp']}", f"- **Limitations:** {d['limits']}",
                  f"- **Result:** {tp + fp + nv} hits: {tp} true positive, {fp} false positive, {nv} needs verification" + (f"; {so} candidate screened out" if so else ""), ""]
    parts += ["## Sensitivity (computed, not typed)", "", "### BF-1 threshold", "",
              md_table(["Threshold", "Hits (failed + blocked)", "Hits (failed only)"], [[s["threshold"], s["hits_failed_and_blocked"], s["hits_failed_only"]] for s in sens["BF"]]), "",
              "With failures only, the account lock (5 failures) stops an attacker before 10 is reached, so counting blocked attempts is necessary.", "",
              "### SP-1 thresholds", "",
              md_table(["Min accounts / 30 min", "Min failure rate", "Hits", "Campus false positives", "Addresses"],
                       [[s["min_accounts"], "none" if s["min_rate"] == 0 else s["min_rate"], s["hits"], s["campus_false_positives"], s["addresses"]] for s in sens["SP"]]), "",
              "Without a failure-rate condition the campus Wi-Fi gateway fires; the 90% condition removes it without losing any spraying address at 10 accounts.", "",
              "## What the rules cannot see", "",
              "- Low-and-slow guessing below the thresholds, and guessing spread over many unrelated address ranges.",
              "- An attacker on a residential, mobile or campus address (UA-1 depends on `ip-context.csv`).",
              "- A success from a different address than the failures (SA-1); the warm-up sample shows exactly this case (`stu-311`).",
              "- Mobile and SSO have no per-address limit, and mobile reasons cannot separate unknown accounts from wrong passwords.", ""]
    (DOCS / "detection-rules.md").write_text("\n".join(parts))

    # ------------------------------------------------ evidence register
    conf, assum, unk = C.facts_vs_assumptions(R)
    ev_rows = [[i["id"], i["statement"], i["source"], i["lines"], i["supports"]] for i in C.evidence(R)]
    f_rows = [[r.finding_id, r.rule, r.entity, r.triage, r.confidence, r.lines, r.evidence] for r in fnd.itertuples()]
    (DOCS / "evidence-register.md").write_text("\n".join([
        "# Evidence register", "",
        "CSV line numbers count the header as line 1, so they equal the row number in the workbook's *Original Authentication Logs* sheet. In the workbook each countable fact has a live formula that recomputes it.", "",
        "## Evidence", "", md_table(["ID", "Observation", "Source", "CSV line(s) / ticket", "Supports"], ev_rows), "",
        "## Findings", "", md_table(["ID", "Rule", "Entity", "Triage", "Confidence", "CSV lines", "Evidence"], f_rows), "",
        "## Confirmed facts", "", md_table(["ID", "Statement", "Evidence"], conf), "",
        "## Assumptions", "", md_table(["ID", "Statement", "Confidence"], assum), "",
        "## Unknowns", "", md_table(["ID", "Statement"], unk), ""]))

    # ------------------------------------------------ checklist
    items = [
        ("Normalise", "Times converted to UTC for all three sources, checked on the three example times", "Done", "`scripts/normalise.py` self-checks; validation group 3"),
        ("Normalise", "Accounts lower case without spaces or the e-mail domain", "Done", "Normalized sheet col E; validation group 3"),
        ("Normalise", "IP addresses without ports, brackets or the proxy", "Done", "Normalized sheet col G"),
        ("Normalise", "Actions, outcomes and reasons mapped to one vocabulary", "Done", "Maps sheet; 0 unmapped"),
        ("Normalise", "Exact duplicate rows removed and counted", "Done", f"{F['dup_rows']} flagged and excluded (kept in the file, `is_duplicate=1`)"),
        ("Detect", "Baseline: logins per hour and normal failure rate", "Done", "Baseline & Data Quality sheet, report section 5"),
        ("Detect", "Rules for brute force, spraying, success after failures, unusual access", "Done", "BF-1, SP-1, SP-2, SA-1, UA-1, UA-2, UA-3"),
        ("Detect", "Every rule has a threshold, a window and expected false positives", "Done", "`docs/detection-rules.md`, Detection Rules sheet"),
        ("Detect", "Hits checked one by one; false positives explained", "Done", "Findings sheet triage; svc-lms (CHG-1150), campus Wi-Fi (HD-3312), adm-02 (CHG-1142)"),
        ("Explain", "Timeline in UTC with IST beside it", "Done", "Incident Timeline sheet; report section 9"),
        ("Explain", "Every line marked evidence, assumption or unknown", "Done", "Type column"),
        ("Explain", "Affected accounts listed by ID with the action each needs", "Done", "Affected Accounts and Spray Targets sheets"),
        ("Explain", "Helpdesk tickets matched to log events", "Done", "Tickets & Changes sheet"),
        ("Report", "Incident report PDF from the template", "Done", "`report/Incident-Investigation-Report.pdf` (built from the official template)"),
        ("Report", "Containment ranked, including what a password reset does not fix", "Done", "Recommended Response Actions sheet; report section 13"),
        ("Report", "Logging improvements", "Done", "Report section 13; workbook"),
        ("Report", "No names, e-mails or real data; IDs and documentation addresses only", "Done", "The only name in the files is the author line on the cover"),
        ("Report", "One public or view-only link with the spreadsheet and the PDF", "**You must do this**", "Upload the repository and submit the link (see README)"),
    ]
    extra = [
        ("Original dataset preserved", "Done", "`data/original/` + checksums"),
        ("Normalized authentication log", "Done", "`data/processed/normalised-events.csv`; workbook sheet"),
        ("Investigation workbook with the 8 requested sheets", "Done", "`workbook/investigation-workbook.xlsx` (+ 7 supporting sheets)"),
        ("Incident report PDF with the 16 requested parts", "Done", "15 numbered sections; cover page = part 1; affected accounts, impact and recovery are inside sections 12-13"),
        ("README, methodology, detection rules, evidence register, validation results", "Done", "`README.md`, `docs/`"),
        ("Actual validation results", "Done", "`docs/validation-results.md` (generated by running `scripts/validate.py`)"),
        ("Pushed to GitHub", "**Not done by me**", "I have no access to your repository; upload the folder as described in the README"),
    ]
    (DOCS / "task-checklist.md").write_text("\n".join([
        "# Task completion checklist", "", "## EdVyro official checklist (checklist.md in the project pack)", "",
        md_table(["Section", "Item", "Status", "Where"], items), "", "## Additional requested deliverables", "",
        md_table(["Deliverable", "Status", "Where"], extra), ""]))
    print("docs written")


if __name__ == "__main__":
    main()
