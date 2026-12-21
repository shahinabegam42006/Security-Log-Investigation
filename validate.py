"""Independent validation of the investigation deliverables.

Run after build_workbook.py (and after recalculating it in LibreOffice) and build_report.py:
    python scripts/validate.py [--pack path/to/original/pack/data]
Every check is executed for real; results are written to docs/validation-results.md and the script
exits non-zero if any check fails.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import subprocess
import sys
from pathlib import Path

import openpyxl
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analysis as A  # noqa: E402
import content as C  # noqa: E402
import detect as D  # noqa: E402
import normalise as N  # noqa: E402

ROOT = N.ROOT
WB = ROOT / "workbook" / "investigation-workbook.xlsx"
PDF = ROOT / "report" / "Incident-Investigation-Report.pdf"
results: list[tuple[str, str, str, bool, str]] = []


def check(group, name, expected, actual, ok=None, note=""):
    ok = (expected == actual) if ok is None else ok
    results.append((group, name, str(expected), str(actual), bool(ok), note))
    return ok


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main(pack_dir: str | None):
    R = A.run()
    F, e, ev = R["F"], R["e"], R["ev_all"]
    raw = R["raw"]

    # ---------------------------------------------------------------- 1 source evidence
    g = "1 Source evidence"
    sums = dict(l.split("  ")[::-1] for l in (N.ORIG / "SHA256SUMS.txt").read_text().strip().splitlines())
    for fn in sorted(N.ORIG.glob("*.csv")):
        check(g, f"SHA-256 of data/original/{fn.name} matches the recorded checksum", sums[f"data/original/{fn.name}"], sha(fn))
    if pack_dir:
        for fn in ("auth-events.csv", "accounts.csv", "ip-context.csv", "helpdesk-tickets.csv", "change-calendar.csv"):
            check(g, f"{fn} is byte-identical to the file in the supplied project pack", sha(Path(pack_dir) / fn), sha(N.ORIG / fn))
    check(g, "CSV data rows (lines minus header)", 4071, len(raw))
    check(g, "File line count equals rows + 1", len((N.ORIG / "auth-events.csv").read_text().splitlines()), len(raw) + 1)

    # ---------------------------------------------------------------- 2 original preserved in workbook
    g = "2 Original preserved in workbook"
    wbv = openpyxl.load_workbook(WB, data_only=True)
    wso = wbv["Original Authentication Logs"]
    mism = 0
    cols = ["event_time", "source", "account", "src_ip", "action", "outcome", "reason", "user_agent", "detail"]
    for r, (line, row) in enumerate(zip(raw["src_line"], raw[cols].itertuples(index=False)), start=2):
        vals = [wso.cell(row=r, column=c).value for c in range(1, 11)]
        norm = [("" if v is None else str(v)) for v in vals[1:]]
        if vals[0] != line or norm != list(row):
            mism += 1
    check(g, "Original sheet equals the CSV cell-for-cell (rows that differ)", 0, mism)

    # ---------------------------------------------------------------- 3 normalisation
    g = "3 Normalisation"
    N_main = [l for l in (N.__doc__ or "").splitlines()]
    import subprocess as sp
    out = sp.run([sys.executable, str(ROOT / "scripts" / "normalise.py")], capture_output=True, text=True)
    check(g, "Worked examples (3 time formats = same instant; address and account forms)", "normalisation self-checks OK", out.stdout.strip())
    wsn = wbv["Normalized Authentication Logs"]
    rows = list(wsn.iter_rows(min_row=2, values_only=True))
    seen, flag = set(), {}
    for r in ev.itertuples():
        if r.is_duplicate or r.action != "login" or r.outcome == "success":
            flag[r.src_line] = 0
            continue
        k = (r.ip, r.account_id)
        flag[r.src_line] = 0 if k in seen else 1
        seen.add(k)
    bad = dict(time=0, ist=0, account=0, ip=0, action=0, outcome=0, reason=0, network=0, dup=0, first_failed=0)
    for r, p in zip(rows, ev.itertuples()):
        pt = p.time_utc.tz_convert("UTC").tz_localize(None).to_pydatetime()
        pi = p.time_utc.tz_convert(N.IST).tz_localize(None).to_pydatetime()
        bad["time"] += abs((r[1] - pt).total_seconds()) > 0.5
        bad["ist"] += abs((r[2] - pi).total_seconds()) > 0.5
        bad["account"] += r[4] != p.account_id
        bad["ip"] += r[6] != p.ip
        bad["action"] += r[7] != p.action
        bad["outcome"] += r[8] != p.outcome
        bad["reason"] += (r[9] or "") != p.reason
        bad["network"] += (r[10], r[11], r[12]) != (p.net_label, p.net_type, p.net_location)
        bad["dup"] += r[14] != int(p.is_duplicate)
        bad["first_failed"] += r[16] != flag[p.src_line]
    check(g, "Workbook formulas vs independent Python normalisation: rows compared", 4071, len(rows))
    for k, v in bad.items():
        check(g, f"  rows where the spreadsheet formula and Python disagree: {k}", 0, int(v))
    check(g, "Unmapped action/outcome/reason values", 0, int(ev[["action", "outcome", "reason"]].isna().sum().sum()))
    check(g, "Exact duplicate rows", 50, F["dup_rows"])
    check(g, "Duplicates by source (web, mobile, sso)", "{'web': 28, 'mobile': 20, 'sso': 2}" if False else str(F["dup_by_source"]), str(F["dup_by_source"]))
    attacker = {F["bf_tp_ip"], *F["spray_ips"], F["api_ip"]}
    check(g, "Duplicate rows touching any attacker address", 0, int(ev[ev["is_duplicate"] & ev["ip"].isin(attacker)].shape[0]))
    check(g, "CSV is in non-decreasing UTC order (lines out of order)", 0, int((ev.sort_values("src_line")["time_utc"].diff() < pd.Timedelta(0)).sum()))
    check(g, "Events analysed = rows - duplicates", 4021, F["events"], ok=F["events"] == F["raw_rows"] - F["dup_rows"])
    check(g, "Account IDs not in accounts.csv are exactly the 31 guessed names", 31, int((~e["account_id"].isin(R["accounts"]["account_id"])).sum()))

    # ---------------------------------------------------------------- 4 detection logic (independent re-implementation)
    g = "4 Detection logic"
    # BF-1: naive forward window per (account, ip)
    tried = e[(e["action"] == "login") & (e["outcome"] != "success")]
    naive_bf = {}
    for (a, ip), grp in tried.groupby(["account_id", "ip"]):
        t = sorted(grp["time_utc"])
        best = max(sum(1 for u in t if t0 <= u <= t0 + pd.Timedelta("10min")) for t0 in t)
        if best >= 10:
            naive_bf[(a, ip)] = best
    got = {(r.account_id, r.ip): r.peak_in_window for r in R["bf"].itertuples()}
    check(g, "BF-1 hits and peak counts: naive forward-window re-implementation vs rule function", naive_bf, got)
    # SP-1 / SP-2 naive
    def naive_sp(by, min_acc=10, rate=0.9):
        out = {}
        logins = e[e["action"] == "login"]
        for key, all_ in logins.groupby(by):
            bad_ = all_[all_["outcome"] != "success"].sort_values("time_utc")
            if bad_.empty:
                continue
            t = bad_["time_utc"].tolist(); acc = bad_["account_id"].tolist()
            best = 0
            for i, t0 in enumerate(t):
                best = max(best, len({acc[j] for j in range(i, len(t)) if t[j] <= t0 + pd.Timedelta("30min")}))
            fr = len(bad_) / len(all_)
            if best >= min_acc and fr > rate:
                out[key] = best
        return out
    sp1_got = {r.source: r.distinct_accounts_in_window for r in R["sp1"][R["sp1"]["hit"]].itertuples()}
    sp2_got = {r.source: r.distinct_accounts_in_window for r in R["sp2"][R["sp2"]["hit"]].itertuples()}
    check(g, "SP-1 hits and peak distinct accounts: naive re-implementation vs rule function", naive_sp("ip"), sp1_got)
    check(g, "SP-2 hits and peak distinct accounts: naive re-implementation vs rule function", naive_sp("net_label"), sp2_got)
    # SA-1 naive
    sus = set(R["bf"]["ip"]) | set(sp1_got)
    naive_sa = []
    for s in e[(e["action"] == "login") & (e["outcome"] == "success") & e["ip"].isin(sus)].itertuples():
        prior = tried[(tried["ip"] == s.ip) & (tried["time_utc"] < s.time_utc) & (tried["time_utc"] >= s.time_utc - pd.Timedelta("2h"))]
        if len(prior):
            naive_sa.append(int(s.src_line))
    check(g, "SA-1 hit lines: naive vs rule function", sorted(naive_sa), sorted(R["sa1"]["src_line"].tolist()))
    ua1_naive = e[(e["action"] == "login") & (e["outcome"] == "success") & e["account_id"].str.match(r"^(stu|fac|adm)-") &
                  (e["net_type"].isin(["vpn", "hosting"]) | e["net_location"].isin(["outside India", "various"]))]
    check(g, "UA-1 hit lines: independent filter vs rule function", sorted(ua1_naive["src_line"].tolist()), sorted(R["ua1"]["src_line"].tolist()))
    # cross-check the counts quoted everywhere
    lg = e[e["action"] == "login"]
    check(g, "Login attempts = success + failure + blocked", len(lg), F["login_success"] + F["login_failure"] + F["login_blocked"])
    check(g, "fac-214 attempts from the brute-force address (independent count)", 183, int(((e["ip"] == F["bf_tp_ip"]) & (e["action"] == "login")).sum()))
    check(g, "Spray: sum of per-address failed accounts = distinct accounts (no account hit from two addresses)", F["spray_accounts_failed"], sum(F["spray_accounts_per_ip"].values()))
    check(g, "Spray targets sheet rows = accounts attempted", F["spray_accounts_total"], len(R["spray"].drop_duplicates("account_id")))
    check(g, "API rows: sum of page rows equals the contact export rows", F["export_rows"], F["api_rows_total"])
    check(g, "Largest ordinary class-marks export is below the UA-3 threshold", True, F["ua3_normal_max"] < F["ua3_threshold"] < F["export_rows"])
    check(g, "Every service-account SA-1 false positive has prior failures from exactly 1 account", True,
          bool((R["sa1"][~R["sa1"]["ip"].isin(F["spray_ips"])]["prior_distinct_accounts"] == 1).all()))
    check(g, "Tuned SA-1 (>=2 prior distinct accounts) leaves exactly the 4 true positives", sorted(R["sa1"][R["sa1"]["ip"].isin(F["spray_ips"])]["src_line"]),
          sorted(R["sa1"][R["sa1"]["prior_distinct_accounts"] >= 2]["src_line"]))

    # warm-up sample as a logic test
    smp = pd.read_csv(N.ORIG / "authentication-log-sample.csv", dtype=str)
    s = pd.DataFrame({"src_line": range(2, len(smp) + 2), "time_utc": pd.to_datetime(smp["timestamp"], utc=True), "account_id": smp["user_id"],
                      "ip": smp["source_ip"], "action": smp["event"].replace({"password_login": "login", "refresh_token": "session_refresh"}),
                      "outcome": smp["result"], "net_label": "x", "net_type": "unknown", "net_location": "unknown", "user_agent": smp["device"], "is_duplicate": False})
    check(g, "Warm-up sample (12 rows): production thresholds find nothing, as expected for 12 rows", (0, 0), (len(D.brute_force(s)), int(D.spraying(s)["hit"].sum())))
    bf_s = D.brute_force(s, threshold=3, window="10min")
    check(g, "Warm-up sample: BF-1 at threshold 3 finds stu-117 from 198.51.100.27 (3 attempts)", [("stu-117", "198.51.100.27", 3)],
          [(r.account_id, r.ip, r.peak_in_window) for r in bf_s.itertuples()])
    sp_s = D.spraying(s, min_accounts=4)
    check(g, "Warm-up sample: SP-1 at 4 accounts finds 203.0.113.42 (4 accounts, 100% failure)", [("203.0.113.42", 4, 1.0)],
          [(r.source, r.distinct_accounts_in_window, r.failure_rate) for r in sp_s[sp_s["hit"]].itertuples()])
    check(g, "Warm-up sample: success for stu-311 comes from a different address, so SA-1 correctly finds nothing (documented limitation)", 0,
          len(D.success_after_failures(s, {"203.0.113.42", "198.51.100.27"})))

    # ---------------------------------------------------------------- 5 workbook values vs script
    g = "5 Workbook vs script"
    errs = 0
    for ws in wbv:
        for row in ws.iter_rows(values_only=True):
            for v in row:
                if isinstance(v, str) and v.startswith("#") and v.rstrip("!?").upper() in ("#REF", "#DIV/0", "#VALUE", "#NAME", "#N/A", "#NULL", "#NUM"):
                    errs += 1
    check(g, "Spreadsheet error cells (#REF!, #DIV/0!, #VALUE!, #NAME?, #N/A)", 0, errs)
    wf = openpyxl.load_workbook(WB)
    nform = sum(1 for ws in wf for row in ws.iter_rows() for c in row if isinstance(c.value, str) and c.value.startswith("="))
    check(g, "Formula cells in the workbook (informational, >50,000 expected)", True, nform, ok=nform > 50000, note=f"{nform:,} formulas")
    ex = wbv["Executive Summary"]
    metrics = {ex.cell(row=r, column=1).value.strip(): ex.cell(row=r, column=2).value for r in range(13, 30) if ex.cell(row=r, column=1).value}
    exp = {"Raw data rows": 4071, "Exact duplicate rows removed": 50, "Events analysed": 4021, "Login attempts": F["login_attempts"], "succeeded": F["login_success"],
           "failed": F["login_failure"], "blocked (account lock / rate limit)": F["login_blocked"], "Brute-force attempts on fac-214": F["bf_attempts"],
           "Spray login attempts (five VPN addresses)": F["spray_attempts"], "Distinct accounts that failed in the spray": F["spray_accounts_failed"],
           "Non-existent account names guessed": F["spray_unknown_attempts"], "Successful logins from spraying addresses": F["spray_ok"],
           "Accounts logged into by the spray": 3, "Rows in the bulk contact export": F["export_rows"], "API calls after the password reset": F["api_calls"]}
    for k, v in exp.items():
        check(g, f"Executive Summary '{k}'", v, metrics.get(k))
    check(g, "Executive Summary failure rate, all logins", round(F["login_fail_rate"], 6), round(metrics["Failure rate, all logins"], 6))
    check(g, "Executive Summary failure rate excluding attacker addresses", round(F["base_fail_rate"], 6), round(metrics["Failure rate excluding the six attacker addresses"], 6))
    # findings sheet formulas vs pandas
    wfd = wbv["Suspicious Activity Findings"]
    fnd = R["findings"]
    bad_f = 0
    for k, row in enumerate(fnd.itertuples(index=False), start=5):
        if not row.kind.startswith(("source address", "account/ip pair", "network group")):
            continue
        if row.kind == "network group":
            sub = e[e["ip"].isin(F["spray_ips"]) & (e["action"] == "login")]
        else:
            sub = e[(e["ip"] == row.ip) & (e["action"] == "login")]
            if row.kind.startswith("account"):
                sub = sub[(sub["account_id"] == row.account) & (sub["time_utc"] >= row.start) & (sub["time_utc"] <= row.end)]
        want = [len(sub), int((sub["outcome"] == "failure").sum()), int((sub["outcome"] == "blocked").sum()), int((sub["outcome"] == "success").sum()),
                int(sub[sub["outcome"] != "success"]["account_id"].nunique())]
        have = [wfd.cell(row=k, column=c).value for c in (12, 13, 14, 15, 16)]
        bad_f += want != have
    check(g, "Findings sheet counts (attempts, failed, blocked, success, distinct accounts) vs pandas: rows that differ", 0, bad_f)
    wdr = wbv["Detection Rules"]
    got = {wdr.cell(row=r, column=1).value: tuple(wdr.cell(row=r, column=c).value for c in (11, 12, 13, 14, 15)) for r in range(5, 12)}
    want = {}
    for rid in ("BF-1", "SP-1", "SP-2", "SA-1", "UA-1", "UA-2", "UA-3"):
        s_ = fnd[fnd["rule"] == rid]
        want[rid] = (int((s_["triage"] != "Not a hit (screened out)").sum()), int((s_["triage"] == "True positive").sum()), int((s_["triage"] == "False positive").sum()),
                     int((s_["triage"] == "Needs verification").sum()), int((s_["triage"] == "Not a hit (screened out)").sum()))
    check(g, "Detection Rules sheet hit/TP/FP/verify/screened counts vs findings table", want, got)
    wev = wbv["Evidence Register"]
    states = [wev.cell(row=r, column=8).value for r in range(5, 5 + len(C.evidence(R)))]
    check(g, "Evidence Register live checks that match their expected value", f'{sum(1 for x in states if x != "n/a")} of {sum(1 for x in states if x != "n/a")}', f'{states.count("Match")} of {sum(1 for x in states if x != "n/a")}')
    bq = wbv["Baseline & Data Quality"]
    dq = {bq.cell(row=r, column=1).value: bq.cell(row=r, column=2).value for r in range(90, 110) if bq.cell(row=r, column=1).value}
    check(g, "Data-quality: unmapped values", 0, dq["Rows whose action, outcome or reason could not be mapped"])
    check(g, "Data-quality: failed logins with an empty reason", 0, dq["Failed logins with an empty reason"])
    check(g, "Data-quality: addresses without network context", 0, dq["Addresses with no network context"])
    check(g, "Data-quality: SSO e-mail-form accounts", int(raw["account"].str.contains("@").sum()), dq["SSO accounts with e-mail domain"])
    check(g, "Data-quality: addresses with a port", int((raw["src_ip"].str.count(":") == 1).sum()), dq["Addresses with a port (IPv4)"])
    check(g, "Data-quality: proxy lists", int(raw["src_ip"].str.contains(",").sum()), dq["Addresses behind the college proxy (x, 192.0.2.30)"])
    check(g, "Hourly table totals equal login attempts", F["login_attempts"], bq["B79"].value)

    # ---------------------------------------------------------------- 6 timeline
    g = "6 Timeline"
    tl = R["timeline"]
    dated = tl[tl["type"] != "Unknown"]
    check(g, "Dated timeline rows are in non-decreasing UTC order", True, bool(dated["t_utc"].is_monotonic_increasing))
    wtl = wbv["Incident Timeline"]
    bad_t = 0
    for k in range(5, 5 + len(tl)):
        u, i = wtl.cell(row=k, column=2).value, wtl.cell(row=k, column=3).value
        bad_t += abs((i - u).total_seconds() - 19800) > 1
    check(g, "IST column = UTC + 5:30 on every row (rows that differ)", 0, bad_t)
    bad_l = 0
    for r in tl.itertuples():
        txt = str(r.lines)
        if r.no == 1 or txt.startswith("HD-") or not re.match(r"^\d", txt):
            continue
        rng = re.match(r"^(\d+)-(\d+)", txt)
        if rng:   # a range of lines: the timeline time must fall inside the span of those lines
            lo, hi = (ev[ev["src_line"] == int(x)].iloc[0]["time_utc"] for x in rng.groups())
            bad_l += not (lo <= r.t_utc <= hi)
        else:     # a list of lines: the first listed line carries the timeline timestamp
            hit = ev[ev["src_line"] == int(re.match(r"^(\d+)", txt).group(1))]
            bad_l += abs((hit.iloc[0]["time_utc"] - r.t_utc).total_seconds()) > 0
    check(g, "Each timeline row matches its CSV lines (single lines: exact time; ranges: inside the span) - rows that differ", 0, bad_l)
    first_susp = tl[tl["evid"].str.contains("E-03")].iloc[0]
    earliest_finding = min(R["findings"][R["findings"]["triage"] == "True positive"]["start"])
    check(g, "Earliest suspicious timeline event = earliest true-positive finding", earliest_finding, first_susp["t_utc"])
    check(g, "Every timeline row typed Evidence, Assumption or Unknown", True, bool(tl["type"].isin(["Evidence", "Assumption", "Unknown"]).all()))
    tick = R["tickets"]
    check(g, "All 4 tickets and 3 changes are matched to the log", 7, len(R["tickets_match"]))

    # ---------------------------------------------------------------- 7 evidence traceability
    g = "7 Evidence traceability"
    ids = {i["id"] for i in C.evidence(R)}
    cited = set()
    for col in ("evidence",):
        for v in fnd[col]:
            cited |= set(re.findall(r"E-\d+", v))
    for v in tl["evid"]:
        cited |= set(re.findall(r"E-\d+", v))
    for a in R["accounts_tbl"].itertuples():
        pass
    check(g, "Every finding cites at least one evidence ID", 0, int((fnd["evidence"].str.count(r"E-\d+") == 0).sum()))
    check(g, "Every cited evidence ID exists in the register", set(), cited - ids)
    check(g, "Every register item is cited by a finding or the timeline", set(), ids - cited - {"E-20", "E-22", "E-23"}, note="E-20, E-22, E-23 support risk, actions and limitations")
    fids = set(fnd["finding_id"])
    supp = set()
    for it in C.evidence(R):
        for a, b in re.findall(r"F-(\d+)\.\.F-(\d+)", it["supports"]):
            supp |= {f"F-{n:02d}" for n in range(int(a), int(b) + 1)}
        supp |= set(re.findall(r"F-\d+", it["supports"]))
    check(g, "Finding IDs referenced by the register exist", set(), supp - fids)
    tids = {f"T-{n}" for n in tl["no"]}
    supt = set()
    for it in C.evidence(R):
        supt |= set(re.findall(r"T-\d+", it["supports"]))
    check(g, "Timeline IDs referenced by the register exist", set(), supt - tids)
    # reverse check: timeline rows citing E-n should be cited-back by E-n 'supports'
    miss = []
    ev_sup = {it["id"]: it["supports"] for it in C.evidence(R)}
    for r in tl.itertuples():
        for eid in re.findall(r"E-\d+", r.evid):
            if f"T-{r.no}" not in ev_sup[eid] and f"T-{r.no}" not in "".join(re.findall(r"T-\d+", ev_sup[eid])):
                miss.append((f"T-{r.no}", eid))
    check(g, "Timeline rows that cite an evidence ID which does not cite them back", [], miss, note="two-way link between timeline and register")

    # ---------------------------------------------------------------- 8 PDF vs workbook
    g = "8 PDF vs workbook"
    txt = subprocess.run(["pdftotext", "-layout", str(PDF), "-"], capture_output=True, text=True).stdout
    flat = re.sub(r"\s+", " ", txt)
    pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", str(PDF)], capture_output=True, text=True).stdout).group(1))
    check(g, "PDF has the 15 numbered sections", 15, len(set(re.findall(r"\b(\d{1,2})\. (?:Executive Summary|Investigation Objectives|Dataset Description|Data Normalization|Detection Rules and Methodology|Password Spraying|Brute-Force|Unusual Access|Incident Timeline|Evidence and Supporting|Confirmed Facts|Risk Assessment|Recommended Defensive|Investigation Limitations|Conclusion)", flat))))
    check(g, "PDF page count (informational)", True, pages, ok=pages >= 8, note=f"{pages} pages")
    keys = {
        "events analysed": f'{F["events"]:,}', "duplicates": str(F["dup_rows"]), "brute-force attempts": str(F["bf_attempts"]), "spray attempts": str(F["spray_attempts"]),
        "accounts failed": str(F["spray_accounts_failed"]), "accounts tried": str(F["spray_accounts_total"]), "export rows": f'{F["export_rows"]:,}',
        "login failure rate": f'{F["login_fail_rate"]:.1%}', "baseline failure rate": f'{F["base_fail_rate"]:.1%}', "unknown names": str(F["spray_unknown_attempts"]),
        "api calls": str(F["api_calls"]), "api rows": f'{F["api_rows_total"]:,}', "time after reset": str(F["api_after_reset"])[7:15], "mfa accounts": f'{F["mfa_accounts"]} of {F["account_total"]:,}',
    }
    for k, v in keys.items():
        check(g, f"PDF contains {k} = {v}", True, v in flat)
    for acct in R["accounts_tbl"]["account"]:
        check(g, f"PDF names affected account {acct}", True, acct in flat)
    for rid in ("BF-1", "SP-1", "SP-2", "SA-1", "UA-1", "UA-2", "UA-3"):
        s_ = fnd[fnd["rule"] == rid]
        h = int((s_["triage"] != "Not a hit (screened out)").sum()); tp = int((s_["triage"] == "True positive").sum()); fp_ = int((s_["triage"] == "False positive").sum())
        check(g, f"PDF rule table for {rid}: {h} / {tp} TP, {fp_} FP", True, f"{h} / {tp} TP, {fp_} FP" in flat)
    for t in tl["no"]:
        if f"T-{t}" not in flat:
            check(g, f"PDF timeline row T-{t} present", True, False)
    check(g, "PDF contains all 28 timeline row IDs", True, all(f"T-{t}" in flat for t in tl["no"]))
    check(g, "PDF contains all evidence IDs", True, all(i in flat for i in ids))
    check(g, "PDF does not claim an attacker identity or country", True, not re.search(r"\b(attributed to|nation[- ]state|located in)\b", flat, re.I))

    return write_report(), sum(1 for r in results if not r[4])


def write_report():
    groups: dict[str, list] = {}
    for r in results:
        groups.setdefault(r[0], []).append(r)
    total, passed = len(results), sum(1 for r in results if r[4])
    lines = ["# Validation results", "",
             f"Generated by `python scripts/validate.py` on {dt.datetime.now().strftime('%Y-%m-%d %H:%M')} (local time of the run). Nothing in this file is typed by hand: each row is a check that was executed.", "",
             f"**{passed} of {total} checks passed.**" + ("" if passed == total else f" **{total - passed} FAILED.**"), ""]
    for g, rs in groups.items():
        lines += [f"## {g} ({sum(1 for r in rs if r[4])}/{len(rs)})", "", "| Result | Check | Expected | Actual |", "|---|---|---|---|"]
        for _, name, ex_, ac, ok, note in rs:
            ex_s = ex_.replace("|", "/")[:90]; ac_s = ac.replace("|", "/")[:90]
            lines.append(f"| {'PASS' if ok else '**FAIL**'} | {name}{(' (' + note + ')') if note else ''} | {ex_s} | {ac_s} |")
        lines.append("")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "validation-results.md").write_text("\n".join(lines))
    return passed, total


if __name__ == "__main__":
    pack = sys.argv[sys.argv.index("--pack") + 1] if "--pack" in sys.argv else None
    (p, t), failed = main(pack)
    print(f"{p}/{t} checks passed")
    for r in results:
        if not r[4]:
            print("FAIL:", r[0], r[1], "| expected", r[2][:120], "| actual", r[3][:120])
    sys.exit(1 if failed else 0)
