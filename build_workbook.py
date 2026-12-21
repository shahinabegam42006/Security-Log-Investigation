"""Build workbook/investigation-workbook.xlsx.

Original rows are written as text, untouched. The normalised sheet is formula-driven from the
original sheet, so every normalised value is traceable to its CSV line. Counts in the findings,
rules, evidence and summary sheets are COUNTIFS over the normalised sheet.
"""
from __future__ import annotations

import pandas as pd
from openpyxl import Workbook
from openpyxl.chart import LineChart, Reference
from openpyxl.comments import Comment
from openpyxl.formatting.rule import CellIsRule, FormulaRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter as CL
from openpyxl.workbook.defined_name import DefinedName
from openpyxl.worksheet.table import Table

import analysis as A
import content as C
import normalise as N

OUT = N.ROOT / "workbook" / "investigation-workbook.xlsx"
FONT = "Arial"
HDR_FILL = PatternFill("solid", fgColor="4C1D95")
SUB_FILL = PatternFill("solid", fgColor="EDE9FE")
NOTE_FILL = PatternFill("solid", fgColor="FFFBEB")
TP_FILL = PatternFill("solid", fgColor="FEE2E2")
FP_FILL = PatternFill("solid", fgColor="DCFCE7")
NV_FILL = PatternFill("solid", fgColor="FEF3C7")
thin = Side(style="thin", color="BFB3D9")
BORDER = Border(left=thin, right=thin, top=thin, bottom=thin)
OS, NS = "'Original Authentication Logs'", "'Normalized Authentication Logs'"


def f(bold=False, color="000000", size=10, italic=False):
    return Font(name=FONT, bold=bold, color=color, size=size, italic=italic)


def title(ws, text, sub=None, width=10):
    ws["A1"] = text
    ws["A1"].font = f(True, "2E1065", 16)
    if sub:
        ws["A2"] = sub
        ws["A2"].font = f(False, "6B7280", 10, True)
    ws.sheet_view.showGridLines = False


def header(ws, row, cols, start=1):
    for i, c in enumerate(cols):
        cell = ws.cell(row=row, column=start + i, value=c)
        cell.font = f(True, "FFFFFF")
        cell.fill = HDR_FILL
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        cell.border = BORDER


def body(ws, r0, r1, c0, c1, wrap=True):
    for r in range(r0, r1 + 1):
        for c in range(c0, c1 + 1):
            cell = ws.cell(row=r, column=c)
            cell.border = BORDER
            cell.alignment = Alignment(wrap_text=wrap, vertical="top")
            if cell.font == Font() or cell.font.name != FONT:
                cell.font = f()


def widths(ws, ws_widths):
    for i, w in enumerate(ws_widths, 1):
        ws.column_dimensions[CL(i)].width = w


def name(wb, nm, ref):
    wb.defined_names[nm] = DefinedName(nm, attr_text=ref)


def naive(ts):
    return pd.Timestamp(ts).tz_convert("UTC").tz_localize(None).to_pydatetime()


def build(R):
    F, e = R["F"], R["e"]
    wb = Workbook()
    wb.remove(wb.active)
    names = ["Executive Summary", "Original Authentication Logs", "Normalized Authentication Logs", "Detection Rules",
             "Suspicious Activity Findings", "Incident Timeline", "Evidence Register", "Recommended Response Actions",
             "Affected Accounts", "Spray Targets", "Baseline & Data Quality", "Tickets & Changes", "Maps", "Ref IP Context", "Ref Accounts"]
    S = {n: wb.create_sheet(n) for n in names}
    for n, color in zip(names, ["4C1D95"] * 8 + ["7C3AED"] * 3 + ["9CA3AF"] * 4):
        S[n].sheet_properties.tabColor = color

    # ================= Original (text, untouched)
    ws = S["Original Authentication Logs"]
    raw = R["raw"]
    hdr = ["csv_line", "event_time", "source", "account", "src_ip", "action", "outcome", "reason", "user_agent", "detail"]
    header(ws, 1, hdr)
    for i, row in enumerate(raw.itertuples(index=False), start=2):
        for j, v in enumerate(row, start=1):
            c = ws.cell(row=i, column=j, value=(int(v) if j == 1 else str(v)))
            if j > 1:
                c.number_format = "@"
    n = len(raw)
    last = n + 1
    for j, w in enumerate([9, 27, 9, 26, 34, 24, 10, 17, 60, 38], 1):
        ws.column_dimensions[CL(j)].width = w
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = f"A1:J{last}"
    for r in ws.iter_rows(min_row=1, max_row=last):
        for c in r:
            c.font = f(c.row == 1, "FFFFFF" if c.row == 1 else "000000", 9 if c.row > 1 else 10)
    ws["A1"].comment = Comment("Columns B-J are the nine columns of data/original/auth-events.csv, unchanged and stored as text. "
                               "csv_line equals the sheet row number and the CSV line number (header = line 1).", "Analyst")
    for nm, col in dict(O_Line="A", O_Time="B", O_Src="C", O_Acct="D", O_IP="E", O_Action="F", O_Outcome="G", O_Reason="H", O_UA="I", O_Detail="J").items():
        name(wb, nm, f"{OS}!${col}$2:${col}${last}")

    # ================= Maps + Ref IP + Ref Accounts
    wm = S["Maps"]
    title(wm, "Normalisation maps", "Raw vocabulary of each source mapped to one vocabulary (from guides/log-sources.md). VLOOKUP is case-insensitive; rows differing only by case map to the same value.")
    r = 4
    src_of = {}
    for src, acts in dict(web=["login", "logout", "session_refresh", "account_lock", "account_unlock", "rate_limit", "password_reset_request",
                              "password_reset_complete", "profile_update", "report_export", "api_token_create", "api_call"],
                         mobile=["LOGIN", "LOGOUT", "TOKEN_REFRESH", "ACCOUNT_LOCKED", "PWD_RESET_REQ", "PWD_RESET_DONE", "PROFILE_UPDATE"],
                         sso=["AUTH", "AUTH_END", "AUTH_LOCK", "EXPORT"]).items():
        for a in acts:
            src_of[a] = src
    act_rows = [(k, src_of[k], N.ACTION_MAP[k]) for k in N.ACTION_MAP]
    out_rows = [("success", "web", "success"), ("failure", "web", "failure"), ("blocked", "web", "blocked"), ("OK", "mobile", "success"),
                ("ok", "mobile", "success"), ("FAIL", "mobile", "failure"), ("fail", "mobile", "failure"), ("BLOCKED", "mobile", "blocked"),
                ("1", "sso", "success"), ("0", "sso", "failure"), ("9", "sso", "blocked")]
    rsn_rows = [("bad_password", "web", "bad_password"), ("unknown_account", "web", "unknown_account"), ("locked", "web", "locked"),
                ("rate_limited", "web", "rate_limited"), ("BAD_CREDENTIALS", "mobile", "bad_credentials_or_unknown"), ("LOCKED", "mobile", "locked"),
                ("RATE_LIMITED", "mobile", "rate_limited"), ("E101", "sso", "bad_password"), ("E102", "sso", "unknown_account"),
                ("E105", "sso", "locked"), ("E109", "sso", "rate_limited")]
    for label, rows, nm in (("Action", act_rows, "MAP_ACTION"), ("Outcome", out_rows, "MAP_OUTCOME"), ("Reason", rsn_rows, "MAP_REASON")):
        header(wm, r, [f"{label}: raw value", "Source", f"{label}: one vocabulary"])
        first = r + 1
        for raw_v, src, std in rows:
            r += 1
            for j, v in enumerate((raw_v, src, std), 1):
                c = wm.cell(row=r, column=j, value=v)
                c.number_format = "@"; c.font = f(); c.border = BORDER
        name(wb, nm, f"Maps!$A${first}:$C${r}")
        r += 2
    wm.cell(row=r, column=1, value="Note: mobile BAD_CREDENTIALS cannot separate a wrong password from an unknown account, so it is kept as bad_credentials_or_unknown rather than guessed.").font = f(False, "6B7280", 9, True)
    r += 2
    header(wm, r, ["Network (ip-context.csv)", "Label", "Type", "Location", "Notes"])
    for _, nrow in R["nets"].iterrows():
        r += 1
        for j, v in enumerate((nrow["network"], nrow["label"], nrow["type"], nrow["location"], nrow["notes"]), 1):
            c = wm.cell(row=r, column=j, value=v); c.font = f(); c.border = BORDER; c.alignment = Alignment(wrap_text=True, vertical="top")
    widths(wm, [34, 36, 28, 18, 60])

    wr = S["Ref IP Context"]
    title(wr, "Distinct client addresses and their network context", "Derived by CIDR match against ip-context.csv (scripts/normalise.py add_network_context). 'unknown' = not in any listed range.")
    header(wr, 3, ["ip", "net_label", "net_type", "net_location"])
    ips = R["ev_all"].drop_duplicates("ip")[["ip", "net_label", "net_type", "net_location"]].sort_values("ip").reset_index(drop=True)
    for i, row in enumerate(ips.itertuples(index=False), start=4):
        for j, v in enumerate(row, 1):
            c = wr.cell(row=i, column=j, value=v); c.font = f(); c.number_format = "@"
    name(wb, "IPCTX", f"'Ref IP Context'!$A$4:$D${3+len(ips)}")
    widths(wr, [34, 38, 14, 16]); wr.freeze_panes = "A4"

    wa = S["Ref Accounts"]
    title(wa, "Account directory (accounts.csv, unchanged)", "IDs only, no names.")
    header(wa, 3, list(R["accounts"].columns))
    acc = R["accounts"]
    for i, row in enumerate(acc.itertuples(index=False), start=4):
        for j, v in enumerate(row, 1):
            wa.cell(row=i, column=j, value=v).font = f()
    endA = 3 + len(acc)
    for nm, col in dict(ACC_ID="A", ACC_ROLE="B", ACC_PROG="C", ACC_MFA="E").items():
        name(wb, nm, f"'Ref Accounts'!${col}$4:${col}${endA}")
    widths(wa, [12, 10, 26, 8, 12, 10, 12]); wa.freeze_panes = "A4"

    # ================= Normalized (formulas)
    wn = S["Normalized Authentication Logs"]
    nh = ["csv_line", "time_utc", "time_ist", "source", "account_id", "ip_first_entry (helper)", "ip", "action_std", "outcome_std", "reason_std",
          "net_label", "net_type", "net_location", "detail", "is_duplicate (script)", "counted", "first_failed_login_for_account_ip"]
    header(wn, 1, nh)
    dup = R["ev_all"]["is_duplicate"].astype(int).tolist()
    for i in range(2, last + 1):
        o = lambda col: f"{OS}!{col}{i}"
        iso = (f'DATE(VALUE(LEFT({o("B")},4)),VALUE(MID({o("B")},6,2)),VALUE(MID({o("B")},9,2)))'
               f'+TIME(VALUE(MID({o("B")},12,2)),VALUE(MID({o("B")},15,2)),VALUE(MID({o("B")},18,2)))')
        off = f'IF(MID({o("B")},20,1)="+",1,-1)*(VALUE(MID({o("B")},21,2))/24+VALUE(MID({o("B")},24,2))/1440)'
        sso = (f'DATE(VALUE(MID({o("B")},7,4)),VALUE(MID({o("B")},4,2)),VALUE(LEFT({o("B")},2)))'
               f'+TIME(VALUE(MID({o("B")},12,2)),VALUE(MID({o("B")},15,2)),VALUE(MID({o("B")},18,2)))-5.5/24')
        vals = [
            f"={o('A')}",
            f'=ROUND(IF({o("C")}="web",{iso},IF({o("C")}="mobile",{iso}-{off},{sso}))*86400,0)/86400',
            f"=ROUND((B{i}+5.5/24)*86400,0)/86400",
            f"={o('C')}",
            f'=LOWER(TRIM(IFERROR(LEFT({o("D")},FIND("@",{o("D")})-1),{o("D")})))',
            f'=TRIM(IFERROR(LEFT({o("E")},FIND(",",{o("E")})-1),{o("E")}))',
            f'=IF(LEFT(F{i},1)="[",MID(F{i},2,FIND("]",F{i})-2),IF(LEN(F{i})-LEN(SUBSTITUTE(F{i},":",""))=1,LEFT(F{i},FIND(":",F{i})-1),F{i}))',
            f'=IFERROR(VLOOKUP({o("F")},MAP_ACTION,3,FALSE),"?")',
            f'=IFERROR(VLOOKUP({o("G")},MAP_OUTCOME,3,FALSE),"?")',
            f'=IF({o("H")}="","",IFERROR(VLOOKUP({o("H")},MAP_REASON,3,FALSE),"?"))',
            f'=IFERROR(VLOOKUP(G{i},IPCTX,2,FALSE),"unknown")',
            f'=IFERROR(VLOOKUP(G{i},IPCTX,3,FALSE),"unknown")',
            f'=IFERROR(VLOOKUP(G{i},IPCTX,4,FALSE),"unknown")',
            f'=IF({o("J")}="","",{o("J")})',
            dup[i - 2],
            f"=1-O{i}",
            f'=IF(AND(H{i}="login",I{i}<>"success",P{i}=1),IF(COUNTIFS($G$2:G{i},G{i},$E$2:E{i},E{i},$H$2:H{i},"login",$I$2:I{i},"<>success",$P$2:P{i},1)=1,1,0),0)',
        ]
        for j, v in enumerate(vals, 1):
            wn.cell(row=i, column=j, value=v)
        wn.cell(row=i, column=2).number_format = "yyyy-mm-dd hh:mm:ss"
        wn.cell(row=i, column=3).number_format = "yyyy-mm-dd hh:mm:ss"
    for rr in wn.iter_rows(min_row=2, max_row=last):
        for c in rr:
            c.font = f(size=9)
    for c in wn[1]:
        c.font = f(True, "FFFFFF")
    widths(wn, [9, 19, 19, 8, 12, 30, 28, 22, 10, 26, 34, 12, 14, 36, 12, 8, 14])
    wn.column_dimensions["F"].hidden = False
    wn.freeze_panes = "B2"; wn.auto_filter.ref = f"A1:Q{last}"
    wn["O1"].comment = Comment("1 = exact copy of an earlier CSV line (log-shipper duplicate). Computed by scripts/normalise.py and cross-checked by scripts/validate.py. Counted events = 1 - is_duplicate.", "Analyst")
    wn["Q1"].comment = Comment("1 on the first failed/blocked login for each account+address pair. Summing it per address gives distinct accounts that failed.", "Analyst")
    for nm, col in dict(N_Line="A", N_UTC="B", N_IST="C", N_Src="D", N_Acct="E", N_IP="G", N_Action="H", N_Outcome="I", N_Reason="J",
                        N_NetLabel="K", N_NetType="L", N_NetLoc="M", N_Detail="N", N_Dup="O", N_Counted="P", N_FirstBad="Q").items():
        name(wb, nm, f"{NS}!${col}$2:${col}${last}")

    # ================= Suspicious Activity Findings
    wf = S["Suspicious Activity Findings"]
    fnd = R["findings"]
    title(wf, "Suspicious activity findings", "One row per rule hit (or screened-out candidate). Counts are live formulas over the normalised sheet; peak-window values come from the sliding-window script.")
    fh = ["Finding ID", "Rule", "Entity", "Hit unit", "Triage", "Classification", "Confidence", "First (UTC)", "Last (UTC)", "First (IST)", "Last (IST)",
          "Login attempts", "Failed", "Blocked", "Succeeded", "Distinct accounts failed", "Failure rate", "Peak in window (script)", "CSV lines", "Evidence", "Interpretation", "_ip", "_acct"]
    header(wf, 4, fh)
    sp1 = R["sp1"].set_index("source")
    bf = R["bf"].set_index("ip")
    sp2 = R["sp2"].set_index("source")
    r0 = 5
    for k, row in enumerate(fnd.itertuples(index=False), start=r0):
        ip, acct = (getattr(row, "ip", None), getattr(row, "account", None))
        ip = "" if pd.isna(ip) else ip
        acct = "" if pd.isna(acct) else acct
        vals = [row.finding_id, row.rule, row.entity, row.kind, row.triage, row.classification, row.confidence,
                naive(row.start), naive(row.end), f"=H{k}+5.5/24", f"=I{k}+5.5/24"]
        for j, v in enumerate(vals, 1):
            wf.cell(row=k, column=j, value=v)
        if row.kind.startswith(("source address", "account/ip pair")) and ip:
            crit = f'N_IP,$V{k},N_Action,"login",N_Counted,1' + (f',N_Acct,$W{k},N_UTC,">="&(H{k}-0.5/86400),N_UTC,"<="&(I{k}+0.5/86400)' if row.kind.startswith("account") else "")
            wf.cell(row=k, column=12, value=f"=COUNTIFS({crit})")
            wf.cell(row=k, column=13, value=f'=COUNTIFS({crit},N_Outcome,"failure")')
            wf.cell(row=k, column=14, value=f'=COUNTIFS({crit},N_Outcome,"blocked")')
            wf.cell(row=k, column=15, value=f'=COUNTIFS({crit},N_Outcome,"success")')
            fb = f'N_IP,$V{k},N_FirstBad,1' + (f',N_Acct,$W{k}' if row.kind.startswith("account") else "")
            wf.cell(row=k, column=16, value=f"=COUNTIFS({fb})")
            wf.cell(row=k, column=17, value=f"=IF(L{k}=0,0,(M{k}+N{k})/L{k})")
            peak = (bf.loc[ip, "peak_in_window"] if row.rule == "BF-1" else sp1.loc[ip, "distinct_accounts_in_window"])
            wf.cell(row=k, column=18, value=int(peak))
        elif row.kind == "network group":
            crit = 'N_NetType,"vpn",N_Action,"login",N_Counted,1'
            wf.cell(row=k, column=12, value=f"=COUNTIFS({crit})")
            wf.cell(row=k, column=13, value=f'=COUNTIFS({crit},N_Outcome,"failure")')
            wf.cell(row=k, column=14, value=f'=COUNTIFS({crit},N_Outcome,"blocked")')
            wf.cell(row=k, column=15, value=f'=COUNTIFS({crit},N_Outcome,"success")')
            wf.cell(row=k, column=16, value='=COUNTIFS(N_NetType,"vpn",N_FirstBad,1)')
            wf.cell(row=k, column=17, value=f"=IF(L{k}=0,0,(M{k}+N{k})/L{k})")
            wf.cell(row=k, column=18, value=int(sp2.iloc[0]["distinct_accounts_in_window"]))
        for j, v in zip((19, 20, 21, 22, 23), (row.lines, row.evidence, row.interpretation, ip, acct)):
            wf.cell(row=k, column=j, value=v)
        for j in (8, 9, 10, 11):
            wf.cell(row=k, column=j).number_format = "yyyy-mm-dd hh:mm:ss"
        wf.cell(row=k, column=17).number_format = "0.0%"
    rN = r0 + len(fnd) - 1
    body(wf, r0, rN, 1, 23)
    wf.column_dimensions["V"].hidden = True; wf.column_dimensions["W"].hidden = True
    widths(wf, [9, 7, 36, 16, 16, 34, 11, 19, 19, 19, 19, 9, 8, 8, 9, 11, 9, 11, 18, 14, 80, 4, 4])
    wf.freeze_panes = "D5"; wf.auto_filter.ref = f"A4:W{rN}"
    for rng, fill, txt in ((f"E{r0}:E{rN}", TP_FILL, "True positive"), (f"E{r0}:E{rN}", FP_FILL, "False positive"), (f"E{r0}:E{rN}", NV_FILL, "Needs verification"), (f"E{r0}:E{rN}", FP_FILL, "Not a hit (screened out)")):
        wf.conditional_formatting.add(rng, FormulaRule(formula=[f'{rng.split(":")[0]}="{txt}"'], fill=fill))
    wf["A3"] = "Triage colours: red = true positive, green = false positive / screened out, amber = needs verification. Counts: account+address rows cover the hit window (first to last); source-address and network rows cover the whole log; event rows are single events (see CSV lines)."
    wf["A3"].font = f(False, "6B7280", 9, True)
    for nm, col in dict(FND_ID="A", FND_Rule="B", FND_Tri="E", FND_Att="L", FND_Fail="M", FND_Blk="N").items():
        name(wb, nm, f"'Suspicious Activity Findings'!${col}${r0}:${col}${rN}")
    FND_ROWS = (r0, rN)

    # ================= Detection Rules
    wd = S["Detection Rules"]
    title(wd, "Detection rules", "Thresholds and windows are the parameters used by scripts/detect.py (RULE_PARAMS). Hit counts are live formulas over the Findings sheet.")
    dh = ["Rule ID", "Pattern", "Logic in plain words", "Fields used", "Threshold", "Window", "Hit unit", "Why this threshold", "Expected false positives", "Limitations",
          "Hits", "True positives", "False positives", "Needs verification", "Screened out", "What changed after checking the hits"]
    header(wd, 4, dh)
    tuning = {
        "BF-1": "Counting blocked attempts as well as failures: with failures only the rule fires on neither case because the lock stops at 5. The svc-lms hit was confirmed as CHG-1150 and kept as a labelled false positive; suppressing approved changes belongs in alerting, not in the rule.",
        "SP-1": "Without the >90% failure-rate condition, campus Wi-Fi gateway 192.0.2.10 would also fire (exam rush). Kept the condition.",
        "SP-2": "No change; confirms the five addresses are one operation.",
        "SA-1": "Seven svc-lms hits are false positives. Improvement for production: require failures from 2 or more distinct accounts (a spray), which leaves exactly the 4 true positives.",
        "UA-1": "Fires on 4 spray logins plus stu-1366. Time-of-day was rejected as a signal: 47 night-time logins come from service accounts on the LMS server (svc-lms 44, svc-backup 3).",
        "UA-2": "Same-account, same-address, same-action rows are grouped into one burst so 15 API calls count as one hit.",
        "UA-3": "adm-02's export is inside CHG-1142; only the unapproved fac-227 export is a true positive.",
    }
    for k, d in enumerate(C.rules_doc(R), start=5):
        vals = [d["id"], d["pattern"], d["logic"], d["fields"], d["threshold"], d["window"], d["unit"], d["why"], d["fp"], d["limits"],
                f'=COUNTIFS(FND_ID,"F-*",FND_Rule,A{k},FND_Tri,"<>Not a hit (screened out)")', f'=COUNTIFS(FND_Rule,A{k},FND_Tri,"True positive")',
                f'=COUNTIFS(FND_Rule,A{k},FND_Tri,"False positive")', f'=COUNTIFS(FND_Rule,A{k},FND_Tri,"Needs verification")',
                f'=COUNTIFS(FND_Rule,A{k},FND_Tri,"Not a hit (screened out)")', tuning[d["id"]]]
        for j, v in enumerate(vals, 1):
            wd.cell(row=k, column=j, value=v)
    body(wd, 5, 11, 1, 16)
    widths(wd, [8, 18, 36, 24, 20, 12, 16, 48, 36, 48, 7, 9, 9, 10, 9, 56])
    wd.freeze_panes = "C5"
    for rr in range(5, 12):
        wd.row_dimensions[rr].height = 120
    r = 14
    wd.cell(row=r, column=1, value="Sensitivity check (computed by script, not typed): what each threshold would have caught").font = f(True, "4C1D95", 11)
    sens = C.sensitivity(R)
    r += 1
    header(wd, r, ["BF threshold", "Hits (failed + blocked)", "Hits (failed only)"])
    for s in sens["BF"]:
        r += 1
        for j, v in enumerate((s["threshold"], s["hits_failed_and_blocked"], s["hits_failed_only"]), 1):
            wd.cell(row=r, column=j, value=v)
    body(wd, r - len(sens["BF"]) + 1, r, 1, 3, wrap=False)
    r += 2
    header(wd, r, ["SP min accounts", "Min failure rate", "Hits", "Campus-NAT false positives", "Addresses that fire"])
    r1 = r + 1
    for s in sens["SP"]:
        r += 1
        for j, v in enumerate((s["min_accounts"], ("none" if s["min_rate"] == 0 else s["min_rate"]), s["hits"], s["campus_false_positives"], s["addresses"]), 1):
            wd.cell(row=r, column=j, value=v)
    body(wd, r1, r, 1, 5, wrap=False)

    # ================= Incident Timeline
    wt = S["Incident Timeline"]
    tl = R["timeline"]
    title(wt, "Incident timeline", "Oldest first. Times are UTC with IST (UTC+5:30) as a formula beside them. Every line is typed Evidence, Assumption or Unknown.")
    th = ["No", "Time (UTC)", "Time (IST)", "Range end (UTC)", "CSV lines / ticket", "Account", "Source IP", "Action", "Result", "What happened",
          "Type", "Confidence", "Suspicious classification", "Rule(s)", "Evidence IDs", "Investigation interpretation"]
    header(wt, 4, th)
    for k, row in enumerate(tl.itertuples(index=False), start=5):
        vals = [f"T-{row.no}", naive(row.t_utc), f"=B{k}+5.5/24", (naive(row.t_end) if row.t_end is not None and not pd.isna(row.t_end) else None),
                row.lines, row.account, row.ip, row.action, row.result, row.what, row.type, row.confidence, row.classification, row.rule, row.evid, row.interp]
        for j, v in enumerate(vals, 1):
            wt.cell(row=k, column=j, value=v)
        for j in (2, 3, 4):
            wt.cell(row=k, column=j).number_format = "yyyy-mm-dd hh:mm:ss"
    tN = 4 + len(tl)
    body(wt, 5, tN, 1, 16)
    widths(wt, [6, 19, 19, 19, 20, 14, 18, 22, 20, 70, 11, 10, 22, 14, 11, 52])
    wt.freeze_panes = "C5"; wt.auto_filter.ref = f"A4:P{tN}"
    for rng, fill, txt in ((f"K5:K{tN}", FP_FILL, "Evidence"), (f"K5:K{tN}", NV_FILL, "Assumption"), (f"K5:K{tN}", TP_FILL, "Unknown")):
        wt.conditional_formatting.add(rng, FormulaRule(formula=[f'K5="{txt}"'], fill=fill))
    wt.cell(row=tN + 2, column=1, value="Earliest suspicious event: T-3. Dated rows are in strict UTC order; the two Unknown rows are listed last.").font = f(False, "6B7280", 9, True)

    # ================= Evidence Register
    we = S["Evidence Register"]
    title(we, "Evidence register", "Each observation, where it comes from, and (where it is a count) a live formula that recomputes it from the normalised log.")
    eh = ["ID", "Observation (what the data shows)", "Source file(s)", "CSV line(s) / ticket", "Supports", "Live check (formula)", "Expected (script)", "Match?"]
    header(we, 4, eh)
    ev_items = C.evidence(R)
    for k, it in enumerate(ev_items, start=5):
        we.cell(row=k, column=1, value=it["id"]); we.cell(row=k, column=2, value=it["statement"]); we.cell(row=k, column=3, value=it["source"])
        we.cell(row=k, column=4, value=it["lines"]); we.cell(row=k, column=5, value=it["supports"])
        if it["check"]:
            we.cell(row=k, column=6, value=it["check"])
            we.cell(row=k, column=7, value=it["expected"])
            we.cell(row=k, column=8, value=f'=IF(F{k}=G{k},"Match","CHECK")')
        else:
            we.cell(row=k, column=6, value="manual: read the cited ticket / CSV line")
            we.cell(row=k, column=8, value="n/a")
    eN = 4 + len(ev_items)
    body(we, 5, eN, 1, 8)
    widths(we, [7, 78, 28, 22, 22, 24, 16, 9])
    we.freeze_panes = "C5"; we.auto_filter.ref = f"A4:H{eN}"
    we.conditional_formatting.add(f"H5:H{eN}", FormulaRule(formula=['H5="Match"'], fill=FP_FILL))
    we.conditional_formatting.add(f"H5:H{eN}", FormulaRule(formula=['H5="CHECK"'], fill=TP_FILL))
    we.column_dimensions["F"].width = 24
    # The check column holds long formulas; keep rows readable
    for rr in range(5, eN + 1):
        we.cell(row=rr, column=6).alignment = Alignment(wrap_text=False, vertical="top")
    r = eN + 2
    conf, assum, unk = C.facts_vs_assumptions(R)
    we.cell(row=r, column=1, value="Confirmed facts vs assumptions vs unknowns").font = f(True, "4C1D95", 11)
    r += 1
    header(we, r, ["ID", "Statement", "Type / confidence", "Evidence IDs"])
    for lst, typ in ((conf, "Confirmed"), (assum, "Assumption"), (unk, "Unknown")):
        for it in lst:
            r += 1
            id_, text = it[0], it[1]
            extra = it[2] if len(it) > 2 else ""
            we.cell(row=r, column=1, value=id_); we.cell(row=r, column=2, value=text)
            we.cell(row=r, column=3, value=typ if typ == "Confirmed" else (f"{typ} ({extra})" if extra else typ)); we.cell(row=r, column=4, value=extra if typ == "Confirmed" else "")
            body(we, r, r, 1, 4)

    # ================= Recommended Response Actions
    wx = S["Recommended Response Actions"]
    title(wx, "Recommended response actions", "Ranked. Immediate actions respond to evidence in this log; long-term actions are improvements. 'Does not fix' says what each step leaves open.")
    header(wx, 4, ["Rank", "Horizon", "Action", "Accounts / scope", "Owner (role)", "Why (evidence)", "What it does not fix", "Evidence IDs", "Status"])
    acts = C.actions(R)
    for k, a in enumerate(acts, start=5):
        for j, v in enumerate((a["rank"], a["horizon"], a["action"], a["scope"], a["owner"], a["why"], a["limits"], a["evidence"], "Open"), 1):
            wx.cell(row=k, column=j, value=v)
    xN = 4 + len(acts)
    body(wx, 5, xN, 1, 9)
    widths(wx, [6, 20, 62, 28, 22, 50, 40, 14, 9])
    wx.freeze_panes = "D5"; wx.auto_filter.ref = f"A4:I{xN}"
    r = xN + 2
    wx.cell(row=r, column=1, value="Logging improvements").font = f(True, "4C1D95", 11)
    for t in C.logging_improvements(R):
        r += 1
        wx.cell(row=r, column=1, value="-"); wx.cell(row=r, column=3, value=t).alignment = Alignment(wrap_text=True)
        wx.cell(row=r, column=3).font = f()

    # ================= Affected Accounts
    wq = S["Affected Accounts"]
    title(wq, "Affected accounts", "Account IDs only. Role and MFA are looked up from accounts.csv; event counts are formulas.")
    header(wq, 4, ["Account", "Role", "MFA", "Events in log", "Status", "What happened", "Evidence (CSV lines)", "Risk", "Action needed", "Owner", "State in the log", "Confidence"])
    at = R["accounts_tbl"]
    for k, row in enumerate(at.itertuples(index=False), start=5):
        vals = [row.account, f'=IFERROR(INDEX(ACC_ROLE,MATCH(A{k},ACC_ID,0)),"not in directory")', f'=IFERROR(INDEX(ACC_MFA,MATCH(A{k},ACC_ID,0)),"n/a")',
                f"=COUNTIFS(N_Acct,A{k},N_Counted,1)", row.status, row.what, row.evidence, row.risk, row.action, row.owner, row.state, row.confidence]
        for j, v in enumerate(vals, 1):
            wq.cell(row=k, column=j, value=v)
    qN = 4 + len(at)
    body(wq, 5, qN, 1, 12)
    widths(wq, [10, 10, 7, 9, 26, 70, 26, 9, 62, 20, 24, 10])
    wq.freeze_panes = "B5"
    wq.cell(row=qN + 2, column=1, value=f'A password reset alone is not enough for fac-227 (token) or stu-1188 (recovery phone). The other {F["spray_accounts_failed"]} spray targets are listed on the Spray Targets sheet.').font = f(False, "6B7280", 9, True)

    # ================= Spray Targets
    wsx = S["Spray Targets"]
    title(wsx, "Spray targets", f'Every account the five VPN addresses tried ({F["spray_accounts_total"]}); outcome is a live formula.')
    header(wsx, 4, ["Account", "In directory?", "Role", "MFA", "Tried from", "Outcome", "Action"])
    sp = R["spray"].sort_values("time_utc").drop_duplicates("account_id")
    comp = {"stu-1188", "fac-227"}
    for k, row in enumerate(sp.itertuples(index=False), start=5):
        a = row.account_id
        act = ("See Affected Accounts: compromised" if a in comp else "See Affected Accounts: probably compromised" if a == "stu-2207"
               else "No such account: no action" if a not in set(R["accounts"]["account_id"]) else "Failed attempt only: no reset on this evidence; watch, offer MFA")
        vals = [a, f'=IF(COUNTIF(ACC_ID,A{k})>0,"yes","no")', f'=IFERROR(INDEX(ACC_ROLE,MATCH(A{k},ACC_ID,0)),"-")', f'=IFERROR(INDEX(ACC_MFA,MATCH(A{k},ACC_ID,0)),"-")',
                row.ip, f'=IF(COUNTIFS(N_Acct,A{k},N_NetType,"vpn",N_Action,"login",N_Outcome,"success",N_Counted,1)>0,"SUCCESS","failed/blocked")', act]
        for j, v in enumerate(vals, 1):
            wsx.cell(row=k, column=j, value=v)
    sN = 4 + len(sp)
    body(wsx, 5, sN, 1, 7, wrap=False)
    widths(wsx, [12, 12, 10, 7, 16, 14, 56]); wsx.freeze_panes = "A5"; wsx.auto_filter.ref = f"A4:G{sN}"
    name(wb, "SPR_Outcome", f"'Spray Targets'!$F$5:$F${sN}"); name(wb, "SPR_InDir", f"'Spray Targets'!$B$5:$B${sN}")

    # ================= Baseline & Data Quality
    wbq = S["Baseline & Data Quality"]
    title(wbq, "Baseline and data-quality log", "Hourly login volume and failure rate (IST), then every cleaning decision with the count of rows it touched. All counts are formulas.")
    header(wbq, 4, ["Hour starts (IST)", "Login attempts", "Failed + blocked", "Failure rate", "Attempts excl. attacker addresses", "Failed excl. attacker addresses"])
    ex = "".join(f',N_IP,"<>{ip}"' for ip in sorted(R["sus_ips"] - {"192.0.2.5"}))
    for h in range(72):
        k = 5 + h
        wbq.cell(row=k, column=1, value=f"=DATE(2026,11,16)+{h}/24").number_format = "yyyy-mm-dd hh:mm"
        win = f'N_IST,">="&(A{k}-0.5/86400),N_IST,"<"&(A{k}+1/24-0.5/86400),N_Action,"login",N_Counted,1'
        wbq.cell(row=k, column=2, value=f"=COUNTIFS({win})")
        wbq.cell(row=k, column=3, value=f'=COUNTIFS({win},N_Outcome,"<>success")')
        wbq.cell(row=k, column=4, value=f"=IF(B{k}=0,0,C{k}/B{k})").number_format = "0.0%"
        wbq.cell(row=k, column=5, value=f"=COUNTIFS({win}{ex})")
        wbq.cell(row=k, column=6, value=f'=COUNTIFS({win},N_Outcome,"<>success"{ex})')
    body(wbq, 5, 76, 1, 6, wrap=False)
    wbq.cell(row=78, column=1, value="Summary").font = f(True, "4C1D95", 11)
    summ = [("Total login attempts", "=SUM(B5:B76)"), ("Failed + blocked", "=SUM(C5:C76)"), ("Overall failure rate", "=SUM(C5:C76)/SUM(B5:B76)"),
            ("Failure rate excluding the six attacker addresses", "=SUM(F5:F76)/SUM(E5:E76)"), ("Median logins per hour (excl. attackers)", "=MEDIAN(E5:E76)"),
            ("90th percentile logins per hour (excl. attackers)", "=PERCENTILE(E5:E76,0.9)"), ("Peak logins in one hour", "=MAX(B5:B76)")]
    for i, (a, b) in enumerate(summ, start=79):
        wbq.cell(row=i, column=1, value=a); c = wbq.cell(row=i, column=2, value=b)
        c.number_format = "0.0%" if "rate" in a else "0.0"
    body(wbq, 79, 85, 1, 2, wrap=False)
    ch = LineChart(); ch.title = "Logins per hour (IST), 16-18 Nov"; ch.height = 8; ch.width = 22
    ch.add_data(Reference(wbq, min_col=2, min_row=4, max_row=76), titles_from_data=True)
    ch.add_data(Reference(wbq, min_col=3, min_row=4, max_row=76), titles_from_data=True)
    ch.set_categories(Reference(wbq, min_col=1, min_row=5, max_row=76))
    ch.roundedCorners = False; ch.legend.overlay = False; ch.title.overlay = False
    ch.x_axis.delete = False; ch.y_axis.delete = False; ch.x_axis.number_format = "dd hh:mm"; ch.x_axis.tickLblSkip = 6
    ch.y_axis.title = "attempts"; ch.y_axis.title.overlay = False
    wbq.add_chart(ch, "H4")
    r = 88
    wbq.cell(row=r, column=1, value="Data-cleaning decisions (what was found, what was done, rows affected)").font = f(True, "4C1D95", 11)
    r += 1
    header(wbq, r, ["Check", "Rows (formula)", "Decision"])
    dq = [
        ("Raw data rows in the CSV", "=COUNTA(O_Line)", "All kept in the Original sheet, unchanged."),
        ("  web / mobile / sso rows", '=COUNTIF(O_Src,"web")&" / "&COUNTIF(O_Src,"mobile")&" / "&COUNTIF(O_Src,"sso")', "Three sources, three formats."),
        ("Exact duplicate rows (second copy)", "=SUM(N_Dup)", "Treated as log-shipper copies, flagged is_duplicate=1 and excluded from counts (counted=0)."),
        ("Events analysed", "=SUM(N_Counted)", "Raw rows minus duplicates."),
        ("Web times (UTC, 'Z')", '=COUNTIF(O_Src,"web")', "Parsed as UTC."),
        ("Mobile times (+05:30)", '=COUNTIF(O_Src,"mobile")', "Offset read from the string and subtracted to give UTC."),
        ("SSO times (day-first, IST, no offset)", '=COUNTIF(O_Src,"sso")', "Parsed day-first, treated as IST, minus 5:30 to give UTC."),
        ("Mobile accounts in upper case", '=SUMPRODUCT(--NOT(EXACT(O_Acct,LOWER(O_Acct))))', "Lower-cased."),
        ("Accounts with leading/trailing spaces", "=SUMPRODUCT(--(O_Acct<>TRIM(O_Acct)))", "Trimmed."),
        ("SSO accounts with e-mail domain", '=COUNTIF(O_Acct,"*@*")', "Domain removed; ID kept."),
        ("Addresses with a port (IPv4)", '=SUMPRODUCT(--(LEN(O_IP)-LEN(SUBSTITUTE(O_IP,":",""))=1))', "Port removed."),
        ("Addresses in [brackets]", '=COUNTIF(O_IP,"[*")', "Brackets and port removed (IPv6)."),
        ("Addresses behind the college proxy (x, 192.0.2.30)", '=COUNTIF(O_IP,"*,*")', "First address (the client) kept; proxy dropped."),
        ("Mobile outcome 'ok' / 'fail' in lower case", '=SUMPRODUCT(--EXACT(O_Outcome,"ok"))+SUMPRODUCT(--EXACT(O_Outcome,"fail"))', "Case-insensitive map to success / failure."),
        ("Rows whose action, outcome or reason could not be mapped", '=COUNTIF(N_Action,"?")+COUNTIF(N_Outcome,"?")+COUNTIF(N_Reason,"?")', "Must be 0."),
        ("Mobile BAD_CREDENTIALS rows (ambiguous reason)", '=COUNTIFS(N_Reason,"bad_credentials_or_unknown",N_Counted,1)', "Kept as bad_credentials_or_unknown; not forced into a guess."),
        ("Failed logins with an empty reason", '=COUNTIFS(N_Action,"login",N_Outcome,"<>success",N_Reason,"",N_Counted,1)', "Must be 0."),
        ("Account names that are not in accounts.csv (events)", f'=SUMPRODUCT(--(COUNTIF(ACC_ID,N_Acct)=0),N_Counted)', "Kept as typed: guessed names are evidence, not errors."),
        ("Addresses with no network context", '=COUNTIF(N_NetType,"unknown")', "Must be 0."),
        ("Rows out of time order in the CSV", "=SUMPRODUCT(--(N_UTC<OFFSET(N_UTC,-1,0)))-0", "Informational (see note)."),
    ]
    dq = [d for d in dq if "out of time order" not in d[0]]
    r1 = r + 1
    for a, b, c in dq:
        r += 1
        wbq.cell(row=r, column=1, value=a); wbq.cell(row=r, column=2, value=b); wbq.cell(row=r, column=3, value=c)
    body(wbq, r1, r, 1, 3)
    widths(wbq, [52, 18, 70, 12, 20, 20])
    DQ_ROWS = (r1, r)

    # ================= Tickets & Changes
    wk = S["Tickets & Changes"]
    title(wk, "Helpdesk tickets and approved changes matched to log events", "Each ticket/change is compared with the log before anything is called malicious.")
    header(wk, 4, ["Type", "Reference", "When", "Account / owner", "What was reported", "Status", "What the log shows", "Verdict", "Used for"])
    for k, row in enumerate(R["tickets_match"].itertuples(index=False), start=5):
        for j, v in enumerate((row.kind, row.ref, row.when, row.account, row.claim, row.status, row.log_match, row.verdict, row.used_for), 1):
            wk.cell(row=k, column=j, value=v)
    body(wk, 5, 4 + len(R["tickets_match"]), 1, 9)
    widths(wk, [15, 10, 28, 14, 56, 12, 62, 22, 36])

    # ================= Executive Summary
    wx0 = S["Executive Summary"]
    title(wx0, "Security Log Investigation: Vidyanta portal, 16-18 November 2026 (IST)",
          "EdVyro Virtual Cyber Security Internship - project pack 'Security Log Investigation'. Fictional data; account IDs and documentation-range addresses only.")
    wx0["A3"] = "Prepared by Shahina. Every number in the Key numbers table is a formula over the Normalized sheet."
    wx0["A3"].font = f(False, "6B7280", 9, True)
    wx0["A5"] = "Bottom line"; wx0["A5"].font = f(True, "4C1D95", 12)
    bl = [
        f'Two separate attacks and two false alarms. (1) A scripted brute force on faculty account fac-214 from one hosting address ({F["bf_attempts"]} attempts, none succeeded). '
        f'(2) A password spray from five VPN addresses across {F["spray_accounts_total"]} accounts that got into 3 accounts: stu-1188, stu-2207 and fac-227.',
        f'From the fac-227 session, {F["export_rows"]:,} student contact records were exported and an API token was created. IT reset the password the next day but the token '
        f'kept working and was used again from a hosting address, reading {F["api_rows_total"]:,} student rows.',
        'Confirmed compromise: fac-227 and stu-1188 (log + the user\'s own ticket). Probable: stu-2207. Needs verification: stu-1366. The campus Wi-Fi exam rush and the svc-lms password rotation are false positives.',
        'Most urgent: revoke the sync-tool token, restore stu-1188\'s phone number, enable MFA for faculty, and protect against rotating-address sprays.',
    ]
    for i, t in enumerate(bl, start=6):
        wx0.cell(row=i, column=1, value=t).alignment = Alignment(wrap_text=True, vertical="top")
        wx0.merge_cells(start_row=i, start_column=1, end_row=i, end_column=6)
        wx0.row_dimensions[i].height = 48
        wx0.cell(row=i, column=1).font = f()
    wx0["A11"] = "Key numbers"; wx0["A11"].font = f(True, "4C1D95", 12)
    header(wx0, 12, ["Metric", "Value", "Note"])
    spf = '"SP-1",FND_Tri,"True positive"'
    metrics = [
        ("Raw data rows", "=COUNTA(O_Line)", "auth-events.csv", "#,##0"),
        ("Exact duplicate rows removed", "=SUM(N_Dup)", "Log-shipper copies", "#,##0"),
        ("Events analysed", "=SUM(N_Counted)", "web + mobile + SSO", "#,##0"),
        ("Login attempts", '=COUNTIFS(N_Action,"login",N_Counted,1)', "", "#,##0"),
        ("  succeeded", '=COUNTIFS(N_Action,"login",N_Outcome,"success",N_Counted,1)', "", "#,##0"),
        ("  failed", '=COUNTIFS(N_Action,"login",N_Outcome,"failure",N_Counted,1)', "", "#,##0"),
        ("  blocked (account lock / rate limit)", '=COUNTIFS(N_Action,"login",N_Outcome,"blocked",N_Counted,1)', "", "#,##0"),
        ("Failure rate, all logins", "=(B18+B19)/B16", "failed + blocked", "0.0%"),
        ("Failure rate excluding the six attacker addresses", "='Baseline & Data Quality'!B82", "Baseline: what normal looks like", "0.0%"),
        ("Brute-force attempts on fac-214", f'=COUNTIFS(N_IP,"{F["bf_tp_ip"]}",N_Action,"login",N_Counted,1)', "BF-1, one address", "#,##0"),
        ("Spray login attempts (five VPN addresses)", '=COUNTIFS(N_NetType,"vpn",N_Action,"login",N_Counted,1)', "SP-1 / SP-2", "#,##0"),
        ("Distinct accounts that failed in the spray", '=COUNTIFS(N_NetType,"vpn",N_FirstBad,1)', "Each tried from one address", "#,##0"),
        ("Non-existent account names guessed", '=COUNTIFS(N_Reason,"unknown_account",N_Counted,1)', "e.g. admin, principal, stu-2481+", "#,##0"),
        ("Successful logins from spraying addresses", '=COUNTIFS(FND_Rule,"SA-1",FND_Tri,"True positive")', "SA-1 true positives", "#,##0"),
        ("Accounts logged into by the spray", '=SUMPRODUCT((COUNTIFS(N_Acct,ACC_ID,N_NetType,"vpn",N_Action,"login",N_Outcome,"success",N_Counted,1)>0)*1)', "stu-1188, stu-2207, fac-227", "#,##0"),
        ("Rows in the bulk contact export", f'=COUNTIFS(N_Action,"report_export",N_Acct,"fac-227",N_Counted,1)*{F["export_rows"]}', "From the detail field rows=1478", "#,##0"),
        ("API calls after the password reset", f'=COUNTIFS(N_Action,"api_call",N_Counted,1)', "Token sync-tool, hosting address", "#,##0"),
        ("Rule hits: true / false positive", '=COUNTIFS(FND_Tri,"True positive")&" / "&COUNTIFS(FND_Tri,"False positive")', "All rules, per finding row", "@"),
    ]
    for i, (a, b, c, fmt) in enumerate(metrics, start=13):
        wx0.cell(row=i, column=1, value=a); cc = wx0.cell(row=i, column=2, value=b); cc.number_format = fmt; wx0.cell(row=i, column=3, value=c)
    mN = 12 + len(metrics)
    body(wx0, 13, mN, 1, 3, wrap=False)
    r = mN + 2
    wx0.cell(row=r, column=1, value="Rule results").font = f(True, "4C1D95", 12)
    r += 1
    header(wx0, r, ["Rule", "Hits", "True pos.", "False pos.", "Needs check", "Screened out"])
    for i in range(7):
        r += 1
        rr = 5 + i
        for j, col in enumerate("AKLMNO"):
            wx0.cell(row=r, column=j + 1, value=f"='Detection Rules'!{col}{rr}")
    body(wx0, r - 6, r, 1, 6, wrap=False)
    r += 2
    wx0.cell(row=r, column=1, value="Affected accounts").font = f(True, "4C1D95", 12)
    r += 1
    header(wx0, r, ["Account", "Status", "Confidence"])
    for i in range(len(at)):
        r += 1
        wx0.cell(row=r, column=1, value=f"='Affected Accounts'!A{5+i}"); wx0.cell(row=r, column=2, value=f"='Affected Accounts'!E{5+i}"); wx0.cell(row=r, column=3, value=f"='Affected Accounts'!L{5+i}")
    body(wx0, r - len(at) + 1, r, 1, 3, wrap=False)
    r += 2
    wx0.cell(row=r, column=1, value="Sheets in this workbook").font = f(True, "4C1D95", 12)
    guide = ["Original Authentication Logs: the CSV as received (text, unchanged).", "Normalized Authentication Logs: formulas that standardise time, account, address, action, outcome, reason; duplicates flagged.",
             "Detection Rules / Suspicious Activity Findings: thresholds, hits, triage.", "Incident Timeline / Evidence Register: what happened, with a live check for every counted fact.",
             "Recommended Response Actions / Affected Accounts / Spray Targets: what to do, per account.", "Baseline & Data Quality / Tickets & Changes: what normal looks like, every cleaning decision, tickets and changes matched to the log.",
             "Maps / Ref sheets: lookup tables used by the formulas."]
    for g in guide:
        r += 1
        wx0.cell(row=r, column=1, value=g).font = f()
    widths(wx0, [56, 22, 40, 14, 14, 14])
    wx0.sheet_view.showGridLines = False

    for n_, w_ in S.items():
        w_.sheet_view.zoomScale = 100
    wb.active = 0
    OUT.parent.mkdir(exist_ok=True)
    wb.save(OUT)
    return OUT, dict(find_rows=FND_ROWS, dq_rows=DQ_ROWS, n_rows=n)


if __name__ == "__main__":
    R = A.run()
    print(build(R))
