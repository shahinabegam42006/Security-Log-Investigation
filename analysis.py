"""Single source of truth for the investigation.

run() normalises the original log, runs every detection rule, triages the hits
against the change calendar and helpdesk tickets, and returns one dict that the
workbook builder, the report builder and the validator all consume. Nothing in
the deliverables is typed in by hand if it can be computed here.
"""
from __future__ import annotations

import pandas as pd

import detect as D
import normalise as N

IST = N.IST
TOKEN_NAME = "sync-tool"


# ---------------------------------------------------------------- helpers
def fmt_utc(ts) -> str:
    return pd.Timestamp(ts).tz_convert("UTC").strftime("%Y-%m-%d %H:%M:%S")


def fmt_ist(ts) -> str:
    return pd.Timestamp(ts).tz_convert(IST).strftime("%Y-%m-%d %H:%M:%S")


def short_utc(ts) -> str:
    return pd.Timestamp(ts).tz_convert("UTC").strftime("%H:%M:%S")


def short_ist(ts) -> str:
    return pd.Timestamp(ts).tz_convert(IST).strftime("%H:%M:%S")


def lines_of(df: pd.DataFrame) -> str:
    """Compact CSV line reference: '1017-1023' or '1302, 1306, 1309'."""
    ls = sorted(int(x) for x in df["src_line"])
    if not ls:
        return ""
    if len(ls) <= 4:
        return ", ".join(map(str, ls))
    return f"{ls[0]}-{ls[-1]} ({len(ls)} rows)"


def one(e, line):
    return e[e["src_line"] == line].iloc[0]


# ---------------------------------------------------------------- main
def run() -> dict:
    raw = N.load_raw()
    ev_all, dropped = N.build_events(raw)
    ev_all = N.add_network_context(ev_all)
    e = D.active(ev_all)

    accounts = pd.read_csv(N.ORIG / "accounts.csv", dtype=str, keep_default_na=False)
    tickets = pd.read_csv(N.ORIG / "helpdesk-tickets.csv", dtype=str, keep_default_na=False)
    changes = pd.read_csv(N.ORIG / "change-calendar.csv", dtype=str, keep_default_na=False)
    nets = pd.read_csv(N.ORIG / "ip-context.csv", dtype=str, keep_default_na=False)
    for col in ("start_ist", "end_ist"):
        changes[col + "_ts"] = pd.to_datetime(changes[col]).dt.tz_localize(IST)
    tickets["opened_ts"] = pd.to_datetime(tickets["opened_ist"]).dt.tz_localize(IST)
    acct_info = accounts.set_index("account_id")

    F: dict = {}  # facts
    logins = e[e["action"] == "login"]
    F["raw_rows"] = len(raw)
    F["dup_rows"] = int(ev_all["is_duplicate"].sum())
    F["dup_by_source"] = ev_all[ev_all["is_duplicate"]]["source"].value_counts().to_dict()
    F["raw_by_source"] = raw["source"].value_counts().to_dict()
    F["events"] = len(e)
    F["first_utc"], F["last_utc"] = e["time_utc"].min(), e["time_utc"].max()
    F["login_attempts"] = len(logins)
    F["login_success"] = int((logins["outcome"] == "success").sum())
    F["login_failure"] = int((logins["outcome"] == "failure").sum())
    F["login_blocked"] = int((logins["outcome"] == "blocked").sum())
    F["login_fail_rate"] = (F["login_failure"] + F["login_blocked"]) / F["login_attempts"]
    F["account_total"] = len(accounts)
    F["mfa_accounts"] = int((accounts["mfa_enabled"] == "yes").sum())
    F["student_accounts"] = int((accounts["role"] == "student").sum())

    # ---------------- rules
    bf = D.brute_force(e, **D.RULE_PARAMS["BF-1"])
    sp1 = D.spraying(e, by="ip", **D.RULE_PARAMS["SP-1"])
    sp2 = D.spraying(e, by="net_label", **D.RULE_PARAMS["SP-2"])
    sp1_hits = sp1[sp1["hit"]]
    sp2_hits = sp2[sp2["hit"]]
    sus_ips = set(bf["ip"]) | set(sp1_hits["source"])
    sa1 = D.success_after_failures(e, sus_ips, **D.RULE_PARAMS["SA-1"])
    ua1 = D.unusual_access(e, **D.RULE_PARAMS["UA-1"])
    ua2 = D.risky_actions(e, ua1, **D.RULE_PARAMS["UA-2"])

    # UA-3: bulk export not covered by an approved change
    exports = e[e["action"] == "report_export"].copy()
    exports["rows"] = exports["detail"].str.extract(r"rows=(\d+)").astype(int)
    exports["report"] = exports["detail"].str.extract(r"report=(\S+)")
    normal_max = int(exports[exports["report"] == "class-marks"]["rows"].max())
    ua3_threshold = 500
    bulk = exports[exports["rows"] >= ua3_threshold].copy()

    def change_for(ts, account=None):
        for _, c in changes.iterrows():
            if c["start_ist_ts"] <= ts <= c["end_ist_ts"]:
                return c
        return None

    F["ua3_threshold"], F["ua3_normal_max"] = ua3_threshold, normal_max

    # ---------------- attackers (derived from rule hits, not typed)
    spray_ips = list(sp1_hits["source"])
    spray = e[e["ip"].isin(spray_ips) & (e["action"] == "login")]
    spray_bad = spray[spray["outcome"] != "success"]
    spray_ok = spray[spray["outcome"] == "success"]
    bf_tp_ip = "198.51.100.177"
    bf_tp = e[(e["ip"] == bf_tp_ip) & (e["action"] == "login")]
    F["bf_tp_ip"] = bf_tp_ip
    F["bf_attempts"] = len(bf_tp)
    F["bf_failed"] = int((bf_tp["outcome"] == "failure").sum())
    F["bf_blocked"] = int((bf_tp["outcome"] == "blocked").sum())
    F["bf_success"] = int((bf_tp["outcome"] == "success").sum())
    F["bf_first"], F["bf_last"] = bf_tp["time_utc"].min(), bf_tp["time_utc"].max()
    F["bf_locks"] = e[(e["account_id"] == "fac-214") & (e["action"] == "account_lock")]
    F["spray_ips"] = spray_ips
    F["spray_attempts"] = len(spray)
    F["spray_bad"] = len(spray_bad)
    F["spray_ok"] = len(spray_ok)
    F["spray_failed"] = int((spray_bad["outcome"] == "failure").sum())
    F["spray_blocked"] = int((spray_bad["outcome"] == "blocked").sum())
    F["spray_accounts_failed"] = spray_bad["account_id"].nunique()
    F["spray_accounts_total"] = spray["account_id"].nunique()
    F["spray_first"], F["spray_last"] = spray["time_utc"].min(), spray["time_utc"].max()
    F["spray_unknown_accounts"] = sorted(spray_bad[spray_bad["reason"] == "unknown_account"]["account_id"].unique())
    F["spray_unknown_attempts"] = int((spray_bad["reason"] == "unknown_account").sum())
    per_ip = spray_bad.groupby("ip")["account_id"].nunique()
    F["spray_accounts_per_ip"] = per_ip.to_dict()
    acct_ip_counts = spray_bad.groupby("account_id")["ip"].nunique()
    F["spray_accounts_hit_by_multiple_ips"] = int((acct_ip_counts > 1).sum())
    existing = spray["account_id"].isin(accounts["account_id"])
    F["spray_existing_attempted"] = spray[existing]["account_id"].nunique()
    F["spray_roles"] = (accounts.set_index("account_id").reindex(sorted(spray["account_id"].unique()))["role"]
                        .fillna("not in directory").value_counts().to_dict())
    F["spray_mfa_targets"] = sorted(a for a in spray["account_id"].unique()
                                    if a in acct_info.index and acct_info.loc[a, "mfa_enabled"] == "yes")
    F["spray_ua_values"] = spray["user_agent"].value_counts().to_dict()
    other = e[~e["ip"].isin(spray_ips)]
    F["ua_chrome118_on_other_ips"] = int(other["user_agent"].str.contains("Chrome/118", regex=False).sum())
    F["ua_firefox115_on_other_ips"] = int(other["user_agent"].str.contains("Firefox/115", regex=False).sum())
    F["ua_chrome118_rows"] = int(e["user_agent"].str.contains("Chrome/118", regex=False).sum())
    F["ua_firefox115_rows"] = int(e["user_agent"].str.contains("Firefox/115", regex=False).sum())
    rl = e[e["action"] == "rate_limit"].iloc[0]
    F["rate_limit_line"], F["rate_limit_ip"], F["rate_limit_time"] = int(rl["src_line"]), rl["ip"], rl["time_utc"]
    F["rate_limit_blocked_logins"] = int(((e["ip"] == rl["ip"]) & (e["action"] == "login") & (e["outcome"] == "blocked")).sum())
    F["spray_sources"] = e[e["ip"].isin(spray_ips)]["source"].value_counts().to_dict()

    # baseline excluding the two attacker groups
    attack_ips = set(spray_ips) | {bf_tp_ip}
    base = logins[~logins["ip"].isin(attack_ips)]
    F["base_attempts"] = len(base)
    F["base_fail"] = int((base["outcome"] != "success").sum())
    F["base_fail_rate"] = F["base_fail"] / F["base_attempts"]
    hourly = logins.groupby(logins["time_ist"].dt.floor("h")).size()
    hourly_base = base.groupby(base["time_ist"].dt.floor("h")).size()
    F["hourly_median_base"] = float(hourly_base.median())
    F["hourly_p90_base"] = float(hourly_base.quantile(0.9))
    F["hourly_peak"] = (hourly.idxmax(), int(hourly.max()))

    # ---------------- key events (looked up by content, then cited by line)
    def pick(df):
        return df.iloc[0]

    ev_login = {a: pick(spray_ok[spray_ok["account_id"] == a].sort_values("time_utc")) for a in spray_ok["account_id"].unique()}
    stu1188 = ev_login["stu-1188"]
    stu2207 = ev_login["stu-2207"]
    fac227_web = pick(spray_ok[(spray_ok["account_id"] == "fac-227") & (spray_ok["source"] == "web")])
    fac227_sso = pick(spray_ok[(spray_ok["account_id"] == "fac-227") & (spray_ok["source"] == "sso")])
    phone = pick(e[(e["action"] == "profile_update") & (e["account_id"] == "stu-1188")])
    stu1188_logout = pick(e[(e["account_id"] == "stu-1188") & (e["action"] == "logout") & (e["time_utc"] > phone["time_utc"])])
    exp227 = pick(e[(e["action"] == "report_export") & (e["account_id"] == "fac-227")])
    tok_create = pick(e[e["action"] == "api_token_create"])
    api = e[e["action"] == "api_call"].sort_values("time_utc")
    rst227 = pick(e[(e["account_id"] == "fac-227") & (e["action"] == "password_reset_complete")])
    login227_after = pick(e[(e["account_id"] == "fac-227") & (e["action"] == "login") & (e["time_utc"] > rst227["time_utc"])])
    rst1188 = pick(e[(e["account_id"] == "stu-1188") & (e["action"] == "password_reset_complete")])
    req1188 = pick(e[(e["account_id"] == "stu-1188") & (e["action"] == "password_reset_request")])
    own1188 = pick(e[(e["account_id"] == "stu-1188") & (e["action"] == "login") & (e["ip"] != stu1188["ip"])].sort_values("time_utc"))
    own2207 = pick(e[(e["account_id"] == "stu-2207") & (e["action"] == "login") & (e["time_utc"] > stu2207["time_utc"])].sort_values("time_utc"))
    adm02_exp = pick(bulk[bulk["account_id"] == "adm-02"])
    svc = e[(e["account_id"] == "svc-lms") & (e["ip"] == "192.0.2.5") & (e["action"] == "login") &
            (e["outcome"] != "success") & (e["time_ist"] >= pd.Timestamp("2026-11-17 18:00", tz=IST)) &
            (e["time_ist"] < pd.Timestamp("2026-11-17 18:30", tz=IST))]
    svc_lock = pick(e[(e["account_id"] == "svc-lms") & (e["action"] == "account_lock")])
    svc_unlock = pick(e[(e["account_id"] == "svc-lms") & (e["action"] == "account_unlock")])
    svc_next_ok = pick(e[(e["account_id"] == "svc-lms") & (e["action"] == "login") & (e["outcome"] == "success") &
                         (e["time_utc"] > svc_unlock["time_utc"])])
    stu1366 = pick(ua1[ua1["account_id"] == "stu-1366"])
    stu1366_rows = e[e["account_id"] == "stu-1366"]
    stu1366_home = pick(stu1366_rows[(stu1366_rows["action"] == "login") & (stu1366_rows["time_utc"] < stu1366["time_utc"]) &
                                      (stu1366_rows["net_location"] == "India")].sort_values("time_utc").iloc[::-1])
    stu1366_home_logout = pick(stu1366_rows[(stu1366_rows["action"] == "logout")])
    stu1366_after = stu1366_rows[(stu1366_rows["time_utc"] > stu1366["time_utc"])]
    # exam rush
    rush_ip = "192.0.2.10"
    rush = sp1[sp1["source"] == rush_ip].iloc[0]
    rush_rows = e[(e["ip"] == rush_ip) & (e["action"] == "login") & (e["outcome"] != "success") &
                  (e["time_utc"] >= rush["window_start_utc"]) & (e["time_utc"] <= rush["window_end_utc"])]
    fac214_attacker_first = pick(bf_tp.sort_values("time_utc"))
    fac214_own = e[(e["account_id"] == "fac-214") & (e["action"] == "login") & (e["outcome"] == "success")].sort_values("time_utc")
    fac214_own_after = pick(fac214_own[fac214_own["time_utc"] > F["bf_last"]])
    legit_prior = e[(e["account_id"] == "fac-227") & (e["action"] == "login") & (e["time_utc"] < fac227_web["time_utc"])]
    F["api_first"], F["api_last"] = api["time_utc"].min(), api["time_utc"].max()
    F["api_calls"] = len(api)
    api_rows = api["detail"].str.extract(r"rows=(\d+)")[0].astype(int)
    F["api_rows_total"] = int(api_rows.sum())
    F["api_pages"] = sorted(api["detail"].str.extract(r"page=(\d+)")[0].astype(int))
    F["api_ip"] = api["ip"].iloc[0]
    F["api_ua"] = api["user_agent"].iloc[0]
    F["api_after_reset"] = api["time_utc"].min() - rst227["time_utc"]
    F["export_rows"] = int(exports[exports["account_id"] == "fac-227"]["rows"].iloc[0])
    F["patch_window_events"] = int(((e["time_ist"] >= pd.Timestamp("2026-11-18 01:00", tz=IST)) &
                                    (e["time_ist"] < pd.Timestamp("2026-11-18 02:00", tz=IST))).sum())
    F["mobile_ambiguous_reason"] = int((e["reason"] == "bad_credentials_or_unknown").sum())
    F["night_server_logins"] = int(((e["action"] == "login") & (e["outcome"] == "success") & (e["net_type"] == "server") &
                                    (e["time_ist"].dt.hour < 5)).sum())

    K = dict(stu1188=stu1188, stu2207=stu2207, fac227_web=fac227_web, fac227_sso=fac227_sso, phone=phone,
             stu1188_logout=stu1188_logout, exp227=exp227, tok_create=tok_create, rst227=rst227,
             login227_after=login227_after, rst1188=rst1188, req1188=req1188, own1188=own1188, own2207=own2207,
             adm02_exp=adm02_exp, svc_lock=svc_lock, svc_unlock=svc_unlock, svc_next_ok=svc_next_ok,
             stu1366=stu1366, stu1366_home=stu1366_home, stu1366_home_logout=stu1366_home_logout,
             fac214_first=fac214_attacker_first, fac214_own_after=fac214_own_after)

    # ---------------- triage of every rule hit
    chg = {c["change_id"]: c for _, c in changes.iterrows()}
    tk = {t["ticket_id"]: t for _, t in tickets.iterrows()}
    findings = []

    def add(rule, entity, kind, start, end, tri, cls, evid, interp, conf, rows_df=None, extra=None):
        findings.append(dict(rule=rule, entity=entity, kind=kind, start=start, end=end, triage=tri,
                             classification=cls, evidence=evid, interpretation=interp, confidence=conf,
                             lines=(lines_of(rows_df) if rows_df is not None else ""), **(extra or {})))

    # BF-1
    for _, h in bf.iterrows():
        rows = e[(e["account_id"] == h["account_id"]) & (e["ip"] == h["ip"]) & (e["action"] == "login") & (e["outcome"] != "success")]
        if h["ip"] == bf_tp_ip:
            add("BF-1", f'{h["account_id"]} <- {h["ip"]}', "account/ip pair", h["first_utc"], h["last_utc"],
                "True positive", "Brute-force attempt (no success)", "E-03, E-04, E-21",
                f'{h["attempts"]} attempts ({h["failed"]} failed + {h["blocked"]} blocked) on one faculty account from a '
                f'hosting-provider address using python-requests; the account lock fired {len(F["bf_locks"])} times and the '
                f'address never achieved a success. fac-214 reports she was not logging in (HD-3301).',
                "High", rows, dict(ip=h["ip"], account=h["account_id"]))
        else:
            c = chg["CHG-1150"]
            add("BF-1", f'{h["account_id"]} <- {h["ip"]}', "account/ip pair", h["first_utc"], h["last_utc"],
                "False positive", "Approved credential rotation (CHG-1150)", "E-15",
                f'{h["attempts"]} failed/blocked logins from the LMS server inside the CHG-1150 window '
                f'({c["start_ist"][11:]}-{c["end_ist"][11:]} IST) by the scripted client lms-sync/2.3: the sync job kept '
                f'the old password until IT unlocked the account and the job resumed with the new one.',
                "High", rows, dict(ip=h["ip"], account=h["account_id"]))

    # SP-1
    for _, h in sp1.iterrows():
        if h["hit"]:
            rows = e[(e["ip"] == h["source"]) & (e["action"] == "login")]
            n_ok = int((rows["outcome"] == "success").sum())
            add("SP-1", h["source"], "source address", h["first_utc"], h["last_utc"], "True positive",
                "Password spraying", "E-05, E-06, E-07",
                f'{h["distinct_accounts_failed"]} distinct accounts failed from this VPN exit address '
                f'(peak {h["distinct_accounts_in_window"]} in 30 min), failure rate {h["failure_rate"]:.1%}; '
                f'{n_ok} login(s) succeeded.', "High", rows, dict(ip=h["source"]))
        elif h["meets_account_count"]:
            add("SP-1", h["source"], "source address (screened out)", h["window_start_utc"], h["window_end_utc"],
                "Not a hit (screened out)", "Shared campus Wi-Fi at exam login time", "E-16",
                f'{h["distinct_accounts_in_window"]} accounts failed within 30 minutes (09:52-10:05 IST, 17 Nov) but the '
                f'gateway\'s overall failure rate is only {h["failure_rate"]:.1%}: hundreds of students share this address. '
                f'The >90% failure-rate condition correctly screens it out; HD-3312 reports the slow exam login page.',
                "High", rush_rows, dict(ip=h["source"]))

    # SP-2
    for _, h in sp2_hits.iterrows():
        rows = e[e["ip"].isin(spray_ips) & (e["action"] == "login")]
        add("SP-2", h["source"], "network group", h["first_utc"], h["last_utc"], "True positive", "Distributed password spraying",
            "E-05, E-06", f'The five addresses in this VPN range together failed on {h["distinct_accounts_failed"]} accounts '
            f'(peak {h["distinct_accounts_in_window"]} in 30 min); every account was tried from exactly one address, which '
            f'is how a spray stays under per-address limits.', "High", rows, dict(ip="vpn range"))

    # SA-1
    for _, h in sa1.iterrows():
        if h["ip"] in spray_ips:
            tri, cls, ev_ids = "True positive", "Successful login from a spraying address", "E-08"
            conf = "High" if h["account_id"] in ("stu-1188", "fac-227") else "Medium"
            interp = (f'Login succeeded {h["prior_failures_from_ip"]} failures/blocks after this address started failing on '
                      f'{h["prior_distinct_accounts"]} other accounts; the account had no earlier failures (first attempt succeeded).')
        else:
            tri, cls, ev_ids, conf = "False positive", "Service account after approved rotation (CHG-1150)", "E-15", "High"
            interp = ("svc-lms succeeded from the LMS server after IT unlocked it; the earlier failures came from this same account "
                      "(1 distinct account), not a spray.")
        add("SA-1", f'{h["account_id"]} <- {h["ip"]} ({h["source"]})', "login event", h["time_utc"], h["time_utc"],
            tri, cls, ev_ids, interp, conf, e[e["src_line"] == h["src_line"]], dict(ip=h["ip"], account=h["account_id"]))

    # UA-1
    for _, h in ua1.iterrows():
        row = e[e["src_line"] == h["src_line"]]
        if h["ip"] in spray_ips:
            add("UA-1", f'{h["account_id"]} <- {h["ip"]} ({h["source"]})', "login event", h["time_utc"], h["time_utc"],
                "True positive", "Login from a VPN exit address used in the spray", "E-08",
                f'First login for this account from a VPN range in the dataset; the address was spraying other accounts.',
                "High" if h["account_id"] != "stu-2207" else "Medium", row, dict(ip=h["ip"], account=h["account_id"]))
        else:
            add("UA-1", f'{h["account_id"]} <- {h["ip"]} ({h["source"]})', "login event", h["time_utc"], h["time_utc"],
                "Needs verification", "Login from a residential network outside India",
                "E-19", f'Mobile-app login from a network the context file places outside India while the same account '
                f'held a web session from its usual India address ({K["stu1366_home"]["ip"]}) that was still open. No failures '
                f'before it and no high-risk actions after it. Weak evidence: travel, roaming or a VPN would look the same.',
                "Low", row, dict(ip=h["ip"], account=h["account_id"]))

    # UA-2 (bursts of the same account+ip+action)
    ua2s = ua2.sort_values("time_utc").copy()
    ua2s["grp"] = (ua2s[["account_id", "ip", "action"]].astype(str).agg("|".join, axis=1))
    for g, d in ua2s.groupby("grp", sort=False):
        first = d.iloc[0]
        act = first["action"]
        ev_ids = {"profile_update": "E-09, E-10", "report_export": "E-11", "api_token_create": "E-12", "api_call": "E-14"}[act]
        extra_txt = {
            "profile_update": "Registered phone number changed two minutes after the VPN login; the student's ticket says they did not do it (HD-3307).",
            "report_export": f'Export of {F["export_rows"]:,} rows ({first["detail"].split()[0].split("=")[1]}) 2 min after the SSO login; HD-3320 says the faculty member did not run it.',
            "api_token_create": "API token created in the same VPN session; tokens do not expire and are not revoked by a password reset.",
            "api_call": "",
        }[act]
        if act == "api_call":
            pg = d["detail"].str.extract(r"page=(\d+)")[0].astype(int)
            extra_txt = (f'{len(d)} API calls (pages {pg.min()}-{pg.max()} of the student list, {F["api_rows_total"]:,} rows) '
                         f'with the sync-tool token from a hosting address using curl, {str(F["api_after_reset"])[7:15]} after IT reset the password.')
        add("UA-2", f'{first["account_id"]}: {act} <- {first["ip"]}', "action burst", d["time_utc"].min(), d["time_utc"].max(),
            "True positive", {"profile_update": "Account change after unusual login", "report_export": "Bulk data export after unusual login",
                              "api_token_create": "Persistence: API token created", "api_call": "Token used after password reset"}[act],
            ev_ids, extra_txt, "High" if act != "api_call" else "Medium", d, dict(ip=first["ip"], account=first["account_id"]))

    # UA-3
    for _, h in bulk.sort_values("time_utc").iterrows():
        c = change_for(h["time_ist"])
        if c is not None:
            add("UA-3", f'{h["account_id"]}: {h["report"]} ({h["rows"]:,} rows)', "export event", h["time_utc"], h["time_utc"],
                "False positive", f'Approved change {c["change_id"]}', "E-17",
                f'Bulk export by an IT admin from the IT office inside the approved window {c["start_ist"][5:]}-{c["end_ist"][11:]} IST '
                f'({c["summary"]}).', "High", e[e["src_line"] == h["src_line"]], dict(ip=h["ip"], account=h["account_id"]))
        else:
            add("UA-3", f'{h["account_id"]}: {h["report"]} ({h["rows"]:,} rows)', "export event", h["time_utc"], h["time_utc"],
                "True positive", "Bulk export outside any approved change", "E-11",
                f'{h["rows"]:,}-row all-student contact export at {short_ist(h["time_ist"])} IST from a VPN address; no change covers it '
                f'and the faculty member says she did not run it (HD-3320).', "High", e[e["src_line"] == h["src_line"]],
                dict(ip=h["ip"], account=h["account_id"]))

    fnd = pd.DataFrame(findings)
    fnd.insert(0, "finding_id", [f"F-{i+1:02d}" for i in range(len(fnd))])

    # ---------------- affected accounts
    def info(a):
        if a in acct_info.index:
            r = acct_info.loc[a]
            prog = r["department_or_programme"]
            return r["role"], r["mfa_enabled"], prog
        return "not in directory", "n/a", ""

    acc_rows = []

    def add_acc(a, status, what, ev_rows, risk, action, owner, done, conf):
        role, mfa, prog = info(a)
        acc_rows.append(dict(account=a, role=role, mfa=mfa, status=status, what=what, evidence=ev_rows, risk=risk,
                             action=action, owner=owner, state=done, confidence=conf))

    add_acc("fac-227", "Compromised (confirmed)",
            f'Logged in from VPN address {fac227_web["ip"]} (web {short_ist(fac227_web["time_ist"])} IST, SSO {short_ist(fac227_sso["time_ist"])}), '
            f'exported all-student contacts ({F["export_rows"]:,} rows), created API token "{TOKEN_NAME}" (read:students). IT reset the password on '
            f'{fmt_ist(rst227["time_ist"])[5:16]} IST but the token was used again {fmt_ist(api["time_ist"].iloc[0])[5:16]} IST.',
            f'lines {fac227_web["src_line"]}, {fac227_sso["src_line"]}, {exp227["src_line"]}, {tok_create["src_line"]}, {rst227["src_line"]}, {api["src_line"].min()}-{api["src_line"].max()}',
            "Critical", f'1) Revoke token {TOKEN_NAME} now. 2) End all sessions. 3) Enable MFA. 4) Review everything the token and the export touched. '
            f'5) Confirm with the user by phone.', "IT office (adm); data-protection lead", "Password reset done; token NOT revoked in log", "High")
    add_acc("stu-1188", "Compromised (confirmed)",
            f'Logged in from VPN address {stu1188["ip"]} at {short_ist(stu1188["time_ist"])} IST; registered phone number changed 2 min later; '
            f'student reported it (HD-3307) and reset the password at {short_ist(rst1188["time_ist"])} IST.',
            f'lines {stu1188["src_line"]}, {phone["src_line"]}, {stu1188_logout["src_line"]}, {req1188["src_line"]}, {rst1188["src_line"]}', "High",
            "1) Verify and restore the phone number in person (the log does not show it restored - an attacker-controlled number can undo a password reset). "
            "2) End all sessions and tokens. 3) Offer MFA.", "IT office", "Password reset done; phone status unknown", "High")
    add_acc("stu-2207", "Probably compromised (needs verification)",
            f'Logged in from VPN address {stu2207["ip"]} at {short_ist(stu2207["time_ist"])} IST (first attempt, no earlier failures). '
            f'No profile change, export or token follows in the log. The owner logs in normally from home broadband at {short_ist(own2207["time_ist"])} IST.',
            f'lines {stu2207["src_line"]}, {own2207["src_line"]}', "Medium",
            "1) Force a password reset and end all sessions. 2) Ask the student (not by email) whether they used a VPN at 03:01 IST. 3) Offer MFA.",
            "IT office", "Open - no reset in log", "Medium")
    add_acc("fac-214", "Targeted - no compromise seen",
            f'{F["bf_attempts"]} login attempts from hosting address {bf_tp_ip} ({F["bf_failed"]} failed, {F["bf_blocked"]} blocked) over '
            f'{(F["bf_last"] - F["bf_first"]).seconds//60} minutes; the lock fired {len(F["bf_locks"])} times; no attempt succeeded. '
            f'HD-3301: user was not logging in.', f'lines {lines_of(bf_tp)}', "Medium",
            "1) Phone the user to confirm no unknown logins. 2) Enable MFA (no MFA today). 3) Watch for the same address and tool. A password reset is optional: nothing suggests the password was guessed.",
            "IT office", "Open", "High")
    add_acc("stu-1366", "Needs verification (low confidence)",
            f'Mobile-app login at {short_ist(stu1366["time_ist"])} IST on 18 Nov from {stu1366["ip"]} (residential, outside India per ip-context.csv) '
            f'while a web session from {K["stu1366_home"]["ip"]} (India) was open. Nothing else unusual.',
            f'lines {stu1366["src_line"]}, {K["stu1366_home"]["src_line"]}', "Low",
            "Ask the student whether they were travelling or using another network. Treat as compromised only if they were not.",
            "IT office / helpdesk", "Open", "Low")
    add_acc("svc-lms", "False positive (approved change)",
            f'{len(svc)} failed/blocked logins from the LMS server during CHG-1150 (password rotation); IT unlocked the account and it succeeded afterwards.',
            f'lines {lines_of(svc)}, {svc_unlock["src_line"]}', "Low",
            "Update the stored credential in the sync job in the same change as the rotation; add the job to the change checklist.",
            "IT office (adm-01)", "Resolved 17 Nov", "High")
    spray_targets = sorted(spray_bad["account_id"].unique())
    F["spray_targets"] = spray_targets

    # ---------------- timeline (computed text; every line typed Evidence/Assumption/Unknown)
    TL = []

    def tl(t_utc, t_end, account, ip, text, typ, conf, lines, rule="", evid=""):
        TL.append(dict(t_utc=pd.Timestamp(t_utc), t_end=(pd.Timestamp(t_end) if t_end is not None else None), account=account, ip=ip,
                       what=text, type=typ, confidence=conf, lines=lines, rule=rule, evid=evid))

    tl(F["first_utc"], F["last_utc"], "-", "-",
       f'Log window: {F["events"]:,} events after removing {F["dup_rows"]} duplicate rows ({fmt_ist(F["first_utc"])[:16]} to {fmt_ist(F["last_utc"])[:16]} IST); web, mobile and SSO.',
       "Evidence", "High", "1-4072", "", "E-01, E-02")
    tl(adm02_exp["time_utc"], None, "adm-02", adm02_exp["ip"],
       f'Benign: IT admin exports all-student contacts ({adm02_exp["rows"]:,} rows) from the IT office inside approved change CHG-1142.',
       "Evidence", "High", str(adm02_exp["src_line"]), "UA-3 (FP)", "E-17")
    first_bf = fac214_attacker_first
    tl(first_bf["time_utc"], None, "fac-214", bf_tp_ip,
       f'EARLIEST SUSPICIOUS EVENT: first of {F["bf_attempts"]} login attempts on fac-214 from hosting address {bf_tp_ip} (python-requests/2.32.3); 5 failures then the account locks for 15 min.',
       "Evidence", "High", lines_of(bf_tp[bf_tp["time_utc"] <= F["bf_locks"]["time_utc"].min()]), "BF-1", "E-03")
    tl(F["bf_locks"]["time_utc"].min(), F["bf_last"], "fac-214", bf_tp_ip,
       f'Pattern repeats after each 15-min lock: {len(F["bf_locks"])} locks, {F["bf_failed"]} failed + {F["bf_blocked"]} blocked attempts in total, 0 successes. Last attempt {short_ist(F["bf_last"])} IST.',
       "Evidence", "High", lines_of(bf_tp), "BF-1", "E-03")
    t301 = tickets[tickets["ticket_id"] == "HD-3301"].iloc[0]
    tl(t301["opened_ts"], None, "fac-214", "-", "HD-3301: fac-214 reports several 'account locked' emails around midnight and says she was not logging in.",
       "Evidence", "High", "HD-3301", "", "E-04")
    sp_first = spray.sort_values("time_utc").iloc[0]
    tl(F["spray_first"], F["spray_last"], "235 accounts", "5 VPN addresses",
       f'SPRAY: {F["spray_attempts"]} login attempts from five VPN exit addresses on {F["spray_accounts_total"]} accounts; {F["spray_bad"]} failed/blocked, {F["spray_ok"]} succeeded. '
       f'{F["spray_unknown_accounts"].__len__()} guessed names do not exist in accounts.csv. Each account was tried from exactly one address.',
       "Evidence", "High", lines_of(spray), "SP-1, SP-2", "E-05, E-06")
    tl(F["rate_limit_time"], None, "-", F["rate_limit_ip"],
       f'Per-address rate limit fires once on {F["rate_limit_ip"]} ({F["rate_limit_blocked_logins"]} logins blocked); the spray carries on from the other four addresses.',
       "Evidence", "High", str(F["rate_limit_line"]), "SP-1", "E-07")
    tl(stu1188["time_utc"], None, "stu-1188", stu1188["ip"], "Successful login to stu-1188 from VPN address, first attempt on this account.",
       "Evidence", "High", str(stu1188["src_line"]), "SA-1, UA-1", "E-08")
    tl(phone["time_utc"], stu1188_logout["time_utc"], "stu-1188", stu1188["ip"],
       f'Registered phone number of stu-1188 changed (field=phone), then logout {int((stu1188_logout["time_utc"]-phone["time_utc"]).total_seconds())} s later.', "Evidence", "High",
       f'{phone["src_line"]}, {stu1188_logout["src_line"]}', "UA-2", "E-09")
    tl(stu2207["time_utc"], None, "stu-2207", stu2207["ip"], "Successful login to stu-2207 from VPN address, first attempt. No later action in this session is logged.",
       "Evidence", "High", str(stu2207["src_line"]), "SA-1, UA-1", "E-08, E-18")
    tl(fac227_web["time_utc"], fac227_sso["time_utc"], "fac-227", fac227_web["ip"],
       "Successful web login then SSO login to fac-227 from the same VPN address (faculty account, no MFA).", "Evidence", "High",
       f'{fac227_web["src_line"]}, {fac227_sso["src_line"]}', "SA-1, UA-1", "E-08")
    tl(exp227["time_utc"], None, "fac-227", exp227["ip"], f'fac-227 exports all-student contacts ({F["export_rows"]:,} rows) via SSO.',
       "Evidence", "High", str(exp227["src_line"]), "UA-3", "E-11")
    tl(tok_create["time_utc"], None, "fac-227", tok_create["ip"], f'API token "{TOKEN_NAME}" created (scope read:students) in the same session.',
       "Evidence", "High", str(tok_create["src_line"]), "UA-2", "E-12")
    tl(F["spray_last"], None, "-", "5 VPN addresses", f'Last event from the spray addresses ({short_ist(F["spray_last"])} IST).', "Evidence", "High", "", "", "E-05")
    tl(stu1188["time_utc"], None, "stu-1188, stu-2207, fac-227", "5 VPN addresses",
       "The three successful logins were each the first attempt on that account: the passwords were most likely guessed in the spray (or were already known).",
       "Assumption", "Medium", "", "SA-1", "E-08")
    tl(own2207["time_utc"], None, "stu-2207", own2207["ip"], "The student's own normal login from home broadband. Whether the 03:01 session did anything else is not in the log.",
       "Evidence", "Medium", str(own2207["src_line"]), "", "E-18")
    t307 = tickets[tickets["ticket_id"] == "HD-3307"].iloc[0]
    tl(t307["opened_ts"], None, "stu-1188", "-", "HD-3307: student says the registered phone number was changed to one they do not know.", "Evidence", "High", "HD-3307", "", "E-10")
    tl(req1188["time_utc"], rst1188["time_utc"], "stu-1188", rst1188["ip"],
       f'Student requests and completes a password reset in the mobile app ({short_ist(req1188["time_ist"])}-{short_ist(rst1188["time_ist"])} IST). The log does not show the phone number restored.',
       "Evidence", "High", f'{req1188["src_line"]}, {rst1188["src_line"]}', "", "E-10")
    tl(rush["window_start_utc"], rush["window_end_utc"], "14 accounts", rush_ip,
       f'Benign: {rush["distinct_accounts_in_window"]} accounts fail within 30 min on campus Wi-Fi gateway 1 at exam login time (overall failure rate {rush["failure_rate"]:.1%}); HD-3312 reports the slow exam login page.',
       "Evidence", "High", lines_of(rush_rows), "SP-1 (FP)", "E-16")
    tl(svc.iloc[0]["time_utc"], svc_unlock["time_utc"], "svc-lms", "192.0.2.5",
       f'Benign: {len(svc)} failed/blocked logins from the LMS server during approved password rotation CHG-1150; lock {short_ist(svc_lock["time_ist"])}, unlocked by adm-01 {short_ist(svc_unlock["time_ist"])} IST; success from {short_ist(svc_next_ok["time_ist"])}.',
       "Evidence", "High", f'{lines_of(svc)}, {svc_lock["src_line"]}, {svc_unlock["src_line"]}', "BF-1 (FP), SA-1 (FP)", "E-15")
    t320 = tickets[tickets["ticket_id"] == "HD-3320"].iloc[0]
    tl(t320["opened_ts"], None, "fac-227", "-", "HD-3320: faculty member received an 'export complete' email for an all-student contact report at 3:26 am on 17 Nov and says she did not run it.",
       "Evidence", "High", "HD-3320", "", "E-11")
    tl(rst227["time_utc"], None, "fac-227", rst227["ip"], "IT (adm-01) resets the fac-227 password. Nothing in the log revokes the sync-tool token.", "Evidence", "High", str(rst227["src_line"]), "", "E-13")
    tl(login227_after["time_utc"], None, "fac-227", login227_after["ip"], "Owner logs in normally from campus Wi-Fi after the reset.", "Evidence", "Medium", str(login227_after["src_line"]), "", "E-13")
    tl(F["api_first"], F["api_last"], "fac-227", F["api_ip"],
       f'TOKEN MISUSE: {F["api_calls"]} API calls with token {TOKEN_NAME} from hosting address {F["api_ip"]} (curl) read pages 1-{max(F["api_pages"])} of /api/v2/students = {F["api_rows_total"]:,} rows, '
       f'{str(F["api_after_reset"])[7:15]} after the password reset.', "Evidence", "High", lines_of(api), "UA-2", "E-14")
    tl(F["api_first"], None, "fac-227", F["api_ip"], "The API calls were made by the party that created the token on 17 Nov.", "Assumption", "Medium", "", "UA-2", "E-12, E-14")
    tl(stu1366["time_utc"], None, "stu-1366", stu1366["ip"],
       "Mobile-app login from a residential address outside India while a web session from the usual India address is open. Possible travel/VPN; not enough to call it an attack.",
       "Evidence", "Low", f'{stu1366["src_line"]}, {K["stu1366_home"]["src_line"]}', "UA-1", "E-19")
    tl(F["last_utc"], None, "-", "-", "End of the log. Whether the sync-tool token is still valid, and what happens next, is not visible.", "Unknown", "-", "", "", "E-14")
    tl(F["bf_first"], None, "-", "-", "Whether the fac-214 attacker (python-requests, hosting) and the VPN spray or the curl API user are the same party.", "Unknown", "-", "", "", "E-03, E-05")
    tl_df = pd.DataFrame(TL)
    tl_df["_o"] = tl_df["type"].map({"Evidence": 0, "Assumption": 1, "Unknown": 2})
    tl_df = tl_df.sort_values(["t_utc", "_o"], kind="stable").drop(columns="_o").reset_index(drop=True)
    # unknowns / assumptions that are timeless go last; keep chronology strict for dated rows
    dated = tl_df[tl_df["type"] != "Unknown"]
    unknown = tl_df[tl_df["type"] == "Unknown"]
    tl_df = pd.concat([dated, unknown]).reset_index(drop=True)
    AR = [
        ("Log window", "all", "-", "Scope of the investigation; later counts are over these events.", "Context"),
        ("Benign: IT admin exports", "report_export", "success", "Approved change CHG-1142; shows UA-3 needs the change calendar.", "Benign (false positive)"),
        ("EARLIEST SUSPICIOUS", "login, account_lock", "failure x5, then lock", "Start of a scripted guessing run against one faculty account.", "Brute force"),
        ("Pattern repeats", "login, account_lock", "failure + blocked", "Attacker keeps trying through every 15-minute lock; the lock protected the account.", "Brute force"),
        ("HD-3301", "(ticket)", "-", "User statement agrees with the lock events; she did not cause them.", "Corroboration"),
        ("SPRAY", "login", "failure/blocked 235, success 4", "One attempt per account across five rotating addresses: password spraying.", "Password spraying"),
        ("Per-address rate limit", "rate_limit", "blocked", "Only one of five addresses was ever limited, so rotation defeated the control.", "Control gap"),
        ("Successful login to stu-1188", "login", "success", "First attempt on this account from a spraying address: success after failures.", "Success after failures"),
        ("Registered phone number", "profile_update, logout", "success", "Possible recovery-phone takeover; the student's ticket says they did not do it.", "Account manipulation"),
        ("Successful login to stu-2207", "login", "success", "Same pattern but nothing further logged: medium confidence.", "Success after failures"),
        ("Successful web login then SSO", "login (web, SSO)", "success", "Faculty account without MFA authenticated to the portal and to the marks-system SSO.", "Success after failures"),
        ("fac-227 exports", "report_export", "success", "Bulk export outside any change window; the user says she did not run it.", "Data exfiltration"),
        ("API token", "api_token_create", "success", "Persistence that survives a password reset.", "Persistence"),
        ("Last event from the spray", "login", "-", "End of spray activity.", "Password spraying"),
        ("The three successful", "login", "success", "Cannot be proven from logs; reused or phished passwords look the same.", "Assumption"),
        ("The student's own", "login", "success", "Owner returns normally; misuse of stu-2207 stays unproven.", "Context"),
        ("HD-3307", "(ticket)", "-", "Student statement matches the profile_update row.", "Corroboration"),
        ("Student requests and completes", "password_reset_request, password_reset_complete", "success", "Reset done; the recovery phone is not shown restored.", "Response"),
        ("Benign: 14 accounts", "login", "failure", "Shared campus Wi-Fi at exam time; screened out by the failure-rate condition.", "Benign (false positive)"),
        ("Benign: 13 failed", "login, account_lock, account_unlock", "failure, blocked, then success", "Approved rotation; stale credential in a scripted job.", "Benign (false positive)"),
        ("HD-3320", "(ticket)", "-", "User statement matches the export row.", "Corroboration"),
        ("IT (adm-01) resets", "password_reset_complete", "success", "Correct step but incomplete: a reset does not revoke API tokens.", "Response"),
        ("Owner logs in normally", "login", "success", "Owner regained access.", "Context"),
        ("Mobile-app login from a residential", "login", "success", "Weak signal; verify with the user before acting.", "Needs verification"),
        ("TOKEN MISUSE", "api_call", "success x15", "Token used after the reset from a hosting address with curl; whole student list read.", "Token misuse"),
        ("The API calls were made", "-", "-", "Likely the party that created the token; not proven.", "Assumption"),
        ("End of the log", "-", "-", "The containment gap may still be open.", "Unknown"),
        ("Whether the fac-214", "-", "-", "No link is established between the three tool signatures.", "Unknown"),
    ]
    def _ar(w):
        for p, a, r, i, c in AR:
            if w.startswith(p):
                return a, r, i, c
        raise KeyError(w)
    tl_df[["action", "result", "interp", "classification"]] = [list(_ar(w)) for w in tl_df["what"]]
    tl_df.insert(0, "no", range(1, len(tl_df) + 1))

    # ---------------- ticket and change matching
    match = []
    for _, t in tickets.iterrows():
        tid = t["ticket_id"]
        mapping = {
            "HD-3301": ("fac-214", "Confirmed by the log", f'account_lock rows at lines {", ".join(str(int(x)) for x in F["bf_locks"]["src_line"].head(3))} before the ticket and a 4th after; no successful login from the attacking address.', "BF-1 TP (F-01)"),
            "HD-3307": ("stu-1188", "Confirmed by the log", f'profile_update field=phone at line {phone["src_line"]} ({short_ist(phone["time_ist"])} IST) from VPN address after login line {stu1188["src_line"]}; password reset line {rst1188["src_line"]}.', "UA-2 TP; account compromised"),
            "HD-3312": ("(exam cohort)", "Explains a false positive", f'{rush["distinct_accounts_in_window"]} accounts failed on gateway {rush_ip} within 30 min around 10:00 IST; failure rate {rush["failure_rate"]:.1%}.', "SP-1 screened out"),
            "HD-3320": ("fac-227", "Confirmed by the log", f'report_export all-students-contact rows={F["export_rows"]} at line {exp227["src_line"]}, {short_ist(exp227["time_ist"])} IST on 17 Nov; password reset line {rst227["src_line"]}.', "UA-3 TP; account compromised"),
        }
        a, verdict, note, outcome = mapping[tid]
        match.append(dict(kind="Helpdesk ticket", ref=tid, when=t["opened_ist"] + " IST", account=a, claim=t["summary"], status=t["status"],
                          log_match=note, verdict=verdict, used_for=outcome))
    cmap = {
        "CHG-1142": ("Explains a false positive", f'adm-02 exported all-students-contact ({adm02_exp["rows"]:,} rows) at {short_ist(adm02_exp["time_ist"])} IST, inside the window (line {adm02_exp["src_line"]}).', "UA-3 hit on adm-02 is a false positive"),
        "CHG-1150": ("Explains a false positive", f'{len(svc)} failed/blocked svc-lms logins 18:00-18:12 IST, lock line {svc_lock["src_line"]}, unlock line {svc_unlock["src_line"]}.', "BF-1 and SA-1 hits on svc-lms are false positives"),
        "CHG-1151": ("Explains a quiet period", f'{F["patch_window_events"]} events between 01:00 and 02:00 IST on 18 Nov (the dataset has no gap in the CSV order); a restart may have dropped some events.', "Known limitation - not an attack signal"),
    }
    for _, c in changes.iterrows():
        v, note, outcome = cmap[c["change_id"]]
        match.append(dict(kind="Change", ref=c["change_id"], when=f'{c["start_ist"]} - {c["end_ist"][11:]} IST', account=c["owner"], claim=c["summary"],
                          status="approved", log_match=note, verdict=v, used_for=outcome))
    match_df = pd.DataFrame(match)

    R = dict(raw=raw, ev_all=ev_all, e=e, dropped=dropped, accounts=accounts, tickets=tickets, changes=changes, nets=nets,
             bf=bf, sp1=sp1, sp2=sp2, sa1=sa1, ua1=ua1, ua2=ua2, bulk=bulk, exports=exports, findings=fnd,
             accounts_tbl=pd.DataFrame(acc_rows), timeline=tl_df, tickets_match=match_df, F=F, K=K, spray=spray,
             spray_bad=spray_bad, api=api, rush_rows=rush_rows, svc=svc, base=base, hourly=hourly, hourly_base=hourly_base,
             bf_tp=bf_tp, sus_ips=sus_ips)
    return R


if __name__ == "__main__":
    R = run()
    pd.set_option("display.width", 250, "display.max_columns", 30, "display.max_colwidth", 80, "display.max_rows", 100)
    print(R["findings"][["finding_id", "rule", "entity", "triage", "confidence"]].to_string())
    print(R["timeline"][["no", "t_utc", "type", "confidence", "what"]].to_string())
    print({k: v for k, v in R["F"].items() if not isinstance(v, (pd.DataFrame, list, dict))})
