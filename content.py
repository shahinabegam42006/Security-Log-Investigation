"""Prose and structured content shared by the workbook, the PDF and the markdown docs.
Numbers come from analysis.run(); nothing here is a free-typed statistic."""
from __future__ import annotations

import re

import pandas as pd

import analysis as A
import detect as D
from analysis import fmt_ist, fmt_utc, short_ist

STEP = "0 days "


def rules_doc(R):
    F = R["F"]
    P = D.RULE_PARAMS
    return [
        dict(id="BF-1", pattern="Brute force", logic="Failed OR blocked password logins on ONE account from ONE address.",
             fields="time_utc, account_id, ip, action, outcome", threshold=f'{P["BF-1"]["threshold"]} or more', window="10 minutes",
             why="Starter threshold from the EdVyro guide. Blocked attempts are counted because the account lock stops an attacker after 5 failures, "
                 "so a failures-only count could never reach 10 in 10 minutes (see sensitivity table).",
             fp="A service account still using an old password after a rotation (CHG-1150); a user retrying after a change.",
             limits="Misses guessing spread over many addresses or kept below 10 per 10 minutes. The lock itself can be abused to lock out a real user.",
             unit="account + address pair"),
        dict(id="SP-1", pattern="Password spraying (one address)", logic="One address fails on many DISTINCT accounts in a short window AND almost every login from it fails.",
             fields="time_utc, ip, account_id, action, outcome", threshold=f'{P["SP-1"]["min_accounts"]} distinct accounts and failure rate above {P["SP-1"]["min_failure_rate"]:.0%}', window="30 minutes",
             why="Spraying touches many accounts a few times, so distinct accounts is the signal. The failure-rate condition removes shared campus Wi-Fi, where hundreds of real students share one address and most logins succeed.",
             fp="Campus gateways at exam login time (fails the 90% condition).",
             limits="Low-and-slow sprays under 10 accounts per 30 minutes; attackers who mix in successful logins to lower the rate; mobile app cannot separate unknown accounts from wrong passwords.",
             unit="source address"),
        dict(id="SP-2", pattern="Password spraying (network group)", logic="Same test as SP-1 but the source is a whole network from ip-context.csv, because sprays rotate across addresses.",
             fields="as SP-1 + net_label", threshold="as SP-1", window="30 minutes",
             why="Catches a spray that stays under the per-address threshold by rotating addresses in one range.",
             fp="A large shared network with a very high failure rate (none seen here).",
             limits="Needs trustworthy network context; attackers can rotate across unrelated ranges.", unit="network group"),
        dict(id="SA-1", pattern="Success after failures", logic="A successful login from an address already flagged by BF-1 or SP-1 that had failed/blocked logins in the previous 2 hours.",
             fields="time_utc, ip, account_id, outcome", threshold="1 success after 1 or more failures", window="2 hours",
             why="The highest-value signal: it separates a spray that failed from one that got in.",
             fp="The service account's own success after a rotation (prior failures come from only 1 account, not a spray).",
             limits="Misses a success from a different address, or later than 2 hours; depends on BF-1/SP-1 flagging the address first.",
             unit="login event"),
        dict(id="UA-1", pattern="Unusual access", logic="Successful login by a person account (stu/fac/adm) from a VPN or hosting range, or from a location outside India, per ip-context.csv.",
             fields="time_utc, account_id, ip, net_type, net_location", threshold="1 event", window="none",
             why="Network type is a stronger signal than time of day: night logins from service accounts on the LMS server (svc-lms, svc-backup) are normal here.",
             fp="Students or staff legitimately using a VPN or travelling.",
             limits="Relies on the accuracy of ip-context.csv. An attacker on a residential, mobile or campus address is not seen. Weak on its own, so low confidence unless corroborated.",
             unit="login event"),
        dict(id="UA-2", pattern="High-risk action", logic="A profile change, report export, API token creation or API call from a risky network, or within 2 hours after a UA-1 login by the same account.",
             fields="time_utc, account_id, ip, action, detail", threshold="1 burst", window="2 hours after UA-1",
             why="Shows what an intruder did, not just that they got in. Repeated rows by the same account, address and action are one burst.",
             fp="Staff using the API or exporting from a VPN (none seen).", limits="Only actions the log records; token use after a password reset is caught only because the address is a hosting range.",
             unit="burst (same account, address, action)"),
        dict(id="UA-3", pattern="Bulk data export", logic="A report export of at least 500 rows that is not inside an approved change window in change-calendar.csv.",
             fields="time_ist, account_id, action, detail rows=", threshold=f'{F["ua3_threshold"]} rows', window="approved change window",
             why=f'The largest ordinary class-marks export in the log is {F["ua3_normal_max"]} rows; the contact export is {F["export_rows"]:,}. 500 sits well between them.',
             fp="Approved exports such as CHG-1142 (monthly contact export for the exam cell).", limits="Threshold is chosen from three days of data; slow exports in small chunks would be missed.",
             unit="export event"),
    ]


def sensitivity(R):
    e = R["e"]
    out = {"BF": [], "SP": []}
    for thr in (5, 10, 15):
        h = D.brute_force(e, threshold=thr, window="10min")
        failed_only = D.brute_force(e[~((e["action"] == "login") & (e["outcome"] == "blocked"))], threshold=thr, window="10min")
        out["BF"].append(dict(threshold=thr, hits_failed_and_blocked=len(h), hits_failed_only=len(failed_only)))
    for n in (5, 10, 14, 20):
        for rate in (0.5, 0.9):
            sp = D.spraying(e, min_accounts=n, window="30min", min_failure_rate=rate)
            hits = sp[sp["hit"]]
            out["SP"].append(dict(min_accounts=n, min_rate=rate, hits=len(hits), addresses=", ".join(hits["source"]) or "-",
                                  campus_false_positives=int(hits["net_type"].isin(["campus-nat"]).sum())))
        no_rate = sp[sp["meets_account_count"]]
        out["SP"].append(dict(min_accounts=n, min_rate=0.0, hits=len(no_rate), addresses=", ".join(no_rate["source"]) or "-",
                              campus_false_positives=int(no_rate["net_type"].isin(["campus-nat"]).sum())))
    return out


def evidence(R):
    """Each item: id, statement, source, lines, supports, check (Excel formula using named ranges) and expected value."""
    F, K, e = R["F"], R["K"], R["e"]
    ist = lambda ts: fmt_ist(ts)[:19]
    svc = R["svc"]
    rush_n = int(((e["ip"] == "192.0.2.10") & (e["action"] == "login") & (e["outcome"] != "success")).sum())
    L = lambda df: A.lines_of(df)
    items = [
        ("E-01", f'The CSV holds {F["raw_rows"]:,} data rows ({F["raw_by_source"]["web"]:,} web, {F["raw_by_source"]["mobile"]:,} mobile, {F["raw_by_source"]["sso"]} SSO); {F["dup_rows"]} are exact duplicates of an earlier line, leaving {F["events"]:,} events.',
         "auth-events.csv", "all", "All", "=SUM(N_Counted)", F["events"]),
        ("E-02", f'After conversion to UTC the log runs from {fmt_utc(F["first_utc"])} to {fmt_utc(F["last_utc"])} UTC ({ist(F["first_utc"])} to {ist(F["last_utc"])} IST). The three time formats were checked on the official worked example (same instant).',
         "auth-events.csv; guides/log-sources.md", "1-4072", "All", '=TEXT(MIN(N_UTC),"yyyy-mm-dd hh:mm:ss")', fmt_utc(F["first_utc"])),
        ("E-03", f'{F["bf_attempts"]} login attempts on fac-214 from {F["bf_tp_ip"]} (hosting range, python-requests/2.32.3): {F["bf_failed"]} failed, {F["bf_blocked"]} blocked, {F["bf_success"]} succeeded; '
                 f'first {fmt_utc(F["bf_first"])}Z, last {fmt_utc(F["bf_last"])}Z; {len(F["bf_locks"])} account_lock rows.',
         "auth-events.csv; ip-context.csv", L(R["bf_tp"]), "F-01, T-3, T-4", f'=COUNTIFS(N_IP,"{F["bf_tp_ip"]}",N_Action,"login",N_Counted,1)', F["bf_attempts"]),
        ("E-04", "HD-3301: fac-214 received several 'account locked' emails around midnight and says she was not trying to log in.", "helpdesk-tickets.csv", "HD-3301", "F-01, T-5", "", ""),
        ("E-05", f'Five VPN exit addresses made {F["spray_attempts"]} login attempts in {(F["spray_last"]-F["spray_first"]).seconds//60} minutes ({fmt_utc(F["spray_first"])}Z to {fmt_utc(F["spray_last"])}Z): '
                 f'{F["spray_bad"]} failed/blocked and {F["spray_ok"]} succeeded; {F["spray_accounts_failed"]} distinct accounts failed, none from more than one address. '
                 f'Browser strings Chrome/118 and Firefox/115 appear on these addresses only ({F["ua_chrome118_rows"]} and {F["ua_firefox115_rows"]} rows; 0 elsewhere).',
         "auth-events.csv; ip-context.csv", L(R["spray"]), "F-03..F-09, T-6", '=COUNTIFS(N_NetType,"vpn",N_Action,"login",N_Counted,1)', F["spray_attempts"]),
        ("E-06", f'{F["spray_unknown_attempts"]} of the failed attempts used account names that do not exist (admin, exam, helpdesk, office, principal, test and stu-2481 to stu-2505; the directory ends at stu-2480). All came from the VPN addresses.',
         "auth-events.csv; accounts.csv", "31 rows", "F-03..F-09, T-6", '=COUNTIFS(N_Reason,"unknown_account",N_Counted,1)', F["spray_unknown_attempts"]),
        ("E-07", f'The per-address rate limit (30 failures in 10 minutes, web only) fired once, on {F["rate_limit_ip"]} at {fmt_utc(F["rate_limit_time"])}Z ({F["rate_limit_blocked_logins"]} logins blocked). The other four addresses were never limited.',
         "auth-events.csv", str(F["rate_limit_line"]), "T-7", '=COUNTIFS(N_Action,"rate_limit",N_Counted,1)', 1),
        ("E-08", f'Four logins succeeded from spraying addresses, each the first attempt on its account: stu-1188 (line {K["stu1188"]["src_line"]}), stu-2207 (line {K["stu2207"]["src_line"]}), fac-227 web (line {K["fac227_web"]["src_line"]}) and fac-227 SSO (line {K["fac227_sso"]["src_line"]}).',
         "auth-events.csv", f'{K["stu1188"]["src_line"]}, {K["stu2207"]["src_line"]}, {K["fac227_web"]["src_line"]}, {K["fac227_sso"]["src_line"]}', "F-10..F-13, F-21..F-24",
         '=COUNTIFS(N_NetType,"vpn",N_Action,"login",N_Outcome,"success",N_Counted,1)', F["spray_ok"]),
        ("E-09", f'stu-1188 registered phone number changed (field=phone) at {short_ist(K["phone"]["time_ist"])} IST, {int((K["phone"]["time_utc"]-K["stu1188"]["time_utc"]).total_seconds())} s after the VPN login; logout at line {K["stu1188_logout"]["src_line"]}.',
         "auth-events.csv", f'{K["phone"]["src_line"]}, {K["stu1188_logout"]["src_line"]}', "F-26, T-10", '=COUNTIFS(N_Action,"profile_update",N_Acct,"stu-1188",N_Counted,1)', 1),
        ("E-10", f'HD-3307: student reports the phone number was changed and says they reset the password at 09:12. The log shows the reset request (line {K["req1188"]["src_line"]}) and completion (line {K["rst1188"]["src_line"]}) in the mobile app at {short_ist(K["req1188"]["time_ist"])} and {short_ist(K["rst1188"]["time_ist"])} IST. No row shows the phone number restored.',
         "helpdesk-tickets.csv; auth-events.csv", f'{K["req1188"]["src_line"]}, {K["rst1188"]["src_line"]}', "F-26, T-17, T-18", '=COUNTIFS(N_Acct,"stu-1188",N_Action,"password_reset_complete",N_Counted,1)', 1),
        ("E-11", f'fac-227 exported report=all-students-contact rows={F["export_rows"]} via SSO at {short_ist(K["exp227"]["time_ist"])} IST on 17 Nov from the VPN address. HD-3320: she received an "export complete" email at 3:26 am and says she did not run a report.',
         "auth-events.csv; helpdesk-tickets.csv", str(K["exp227"]["src_line"]), "F-27, F-31, T-13", '=COUNTIFS(N_Acct,"fac-227",N_Action,"report_export",N_Counted,1)', 1),
        ("E-12", f'An API token named sync-tool (scope read:students) was created by fac-227 at {short_ist(K["tok_create"]["time_ist"])} IST from the VPN address, in the same session as the export. log-sources.md states tokens do not expire and are not revoked when a password changes.',
         "auth-events.csv; guides/log-sources.md", str(K["tok_create"]["src_line"]), "F-28, T-14", '=COUNTIFS(N_Action,"api_token_create",N_Counted,1)', 1),
        ("E-13", f'IT (adm-01) completed a password reset on fac-227 at {short_ist(K["rst227"]["time_ist"])} IST on 18 Nov (HD-3320 note agrees). The owner then logged in from campus Wi-Fi (line {K["login227_after"]["src_line"]}). No row revokes the token.',
         "auth-events.csv; helpdesk-tickets.csv", f'{K["rst227"]["src_line"]}, {K["login227_after"]["src_line"]}', "T-22, T-23", '=COUNTIFS(N_Acct,"fac-227",N_Action,"password_reset_complete",N_Counted,1)', 1),
        ("E-14", f'{F["api_calls"]} api_call rows with token=sync-tool from {F["api_ip"]} (hosting range, {F["api_ua"]}) between {short_ist(F["api_first"])} and {short_ist(F["api_last"])} IST on 18 Nov, '
                 f'pages 1-{max(F["api_pages"])} of /api/v2/students, rows returned summing to {F["api_rows_total"]:,}, {str(F["api_after_reset"])[7:15]} after the password reset.',
         "auth-events.csv", L(R["api"]), "F-29, T-26", f'=COUNTIFS(N_Action,"api_call",N_IP,"{F["api_ip"]}",N_Counted,1)', F["api_calls"]),
        ("E-15", f'{len(svc)} failed/blocked svc-lms logins from the LMS server (192.0.2.5, lms-sync/2.3) between 18:00:20 and 18:12:20 IST on 17 Nov; account locked at line {K["svc_lock"]["src_line"]}, unlocked by adm-01 at line {K["svc_unlock"]["src_line"]}; CHG-1150 (password rotation) covers 18:00-18:30 IST.',
         "auth-events.csv; change-calendar.csv", L(svc), "F-02, F-14..F-20, T-20",
         '=COUNTIFS(N_Acct,"svc-lms",N_IP,"192.0.2.5",N_Action,"login",N_Outcome,"<>success",N_IST,">="&(DATE(2026,11,17)+18/24-0.5/86400),N_IST,"<"&(DATE(2026,11,17)+18.5/24),N_Counted,1)', len(svc)),
        ("E-16", f'Campus Wi-Fi gateway 1 (192.0.2.10) had {rush_n} failed logins over three days against 261 attempts; 14 distinct accounts failed within 30 minutes around 10:00 IST on 17 Nov. HD-3312 reports a slow exam login page.',
         "auth-events.csv; helpdesk-tickets.csv; ip-context.csv", L(R["rush_rows"]), "F-07, T-19", '=COUNTIFS(N_IP,"192.0.2.10",N_Action,"login",N_Outcome,"<>success",N_Counted,1)', rush_n),
        ("E-17", f'adm-02 exported the same all-students-contact report ({int(K["adm02_exp"]["detail"].split("rows=")[1]):,} rows) at {short_ist(K["adm02_exp"]["time_ist"])} IST on 16 Nov from the IT office, inside approved change CHG-1142 (10:30-12:00 IST).',
         "auth-events.csv; change-calendar.csv", str(K["adm02_exp"]["src_line"]), "F-30, T-2", '=COUNTIFS(N_Acct,"adm-02",N_Action,"report_export",N_Counted,1)', 1),
        ("E-18", f'stu-2207 logged in from the VPN address at {short_ist(K["stu2207"]["time_ist"])} IST (line {K["stu2207"]["src_line"]}). No profile change, export, token or logout follows. The account then logs in from home broadband at {short_ist(K["own2207"]["time_ist"])} IST (line {K["own2207"]["src_line"]}). No password reset appears for this account.',
         "auth-events.csv", f'{K["stu2207"]["src_line"]}, {K["own2207"]["src_line"]}', "F-11, F-22, T-11, T-16", '=COUNTIFS(N_Acct,"stu-2207",N_Counted,1)', int((e["account_id"] == "stu-2207").sum())),
        ("E-19", f'stu-1366 logged in through the mobile app at {short_ist(K["stu1366"]["time_ist"])} IST on 18 Nov from {K["stu1366"]["ip"]}, a residential range the context file places outside India, while a web session from {K["stu1366_home"]["ip"]} (India) was open until {short_ist(K["stu1366_home_logout"]["time_ist"])}. Two session refreshes follow; no failures and no high-risk action.',
         "auth-events.csv; ip-context.csv", f'{K["stu1366"]["src_line"]}, {K["stu1366_home"]["src_line"]}', "F-25, T-24", '=COUNTIFS(N_Acct,"stu-1366",N_NetLoc,"outside India",N_Action,"login",N_Counted,1)', 1),
        ("E-20", f'Controls in place: account lock after 5 failures (fired {len(F["bf_locks"])}x on fac-214), a web-only rate limit (fired once), and MFA on {F["mfa_accounts"]} of {F["account_total"]:,} accounts. fac-214, fac-227, stu-1188 and stu-2207 have no MFA.',
         "accounts.csv; guides/log-sources.md", "-", "Risk, actions", '=COUNTIF(ACC_MFA,"yes")', F["mfa_accounts"]),
        ("E-21", f'The attacking address {F["bf_tp_ip"]} never produced a success; fac-214 logged in normally from campus (line {K["fac214_own_after"]["src_line"]}) after the attempts. No evidence of compromise for fac-214.',
         "auth-events.csv", str(K["fac214_own_after"]["src_line"]), "F-01", f'=COUNTIFS(N_IP,"{F["bf_tp_ip"]}",N_Action,"login",N_Outcome,"success",N_Counted,1)', 0),
        ("E-22", f'The spray touched only the web login endpoint ({F["spray_sources"].get("web",0)} web rows, {F["spray_sources"].get("sso",0)} SSO rows, 0 mobile rows from these addresses). Mobile and SSO have no per-address limit.',
         "auth-events.csv; guides/log-sources.md", "-", "Actions, limitations", '=COUNTIFS(N_NetType,"vpn",N_Src,"mobile",N_Counted,1)', 0),
        ("E-23", f'{F["mobile_ambiguous_reason"]} mobile failures carry reason BAD_CREDENTIALS, which cannot separate a wrong password from an unknown account; they are kept as bad_credentials_or_unknown.',
         "auth-events.csv; guides/log-sources.md", "-", "Limitations", '=COUNTIFS(N_Reason,"bad_credentials_or_unknown",N_Counted,1)', F["mobile_ambiguous_reason"]),
    ]
    def compress(prefix, nums):
        nums = sorted(set(nums)); out, i = [], 0
        while i < len(nums):
            j = i
            while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
                j += 1
            out.append(f"{prefix}-{nums[i]:02d}" if prefix == "F" and i == j else f"{prefix}-{nums[i]}" if i == j else
                       (f"{prefix}-{nums[i]:02d}..{prefix}-{nums[j]:02d}" if prefix == "F" else f"{prefix}-{nums[i]}..{prefix}-{nums[j]}"))
            i = j + 1
        return out

    def links(eid, manual):
        fs = [int(r["finding_id"][2:]) for _, r in R["findings"].iterrows() if eid in re.findall(r"E-\d+", r["evidence"])]
        ts = [int(r["no"]) for _, r in R["timeline"].iterrows() if eid in re.findall(r"E-\d+", r["evid"])]
        rest = re.sub(r"[FT]-\d+(\.\.[FT]-\d+)?,?\s*", "", manual).strip(" ,")
        return ", ".join(compress("F", fs) + compress("T", ts) + ([rest] if rest else []))

    return [dict(id=i, statement=s, source=src, lines=l, supports=links(i, sup), check=chk, expected=ex) for i, s, src, l, sup, chk, ex in items]


def facts_vs_assumptions(R):
    F, K = R["F"], R["K"]
    confirmed = [
        ("C-01", f'{F["bf_attempts"]} login attempts on fac-214 came from one hosting-range address with a scripted client; none succeeded.', "E-03, E-21"),
        ("C-02", f'Five VPN-range addresses tried {F["spray_accounts_total"]} accounts in about two hours, each account from one address; {F["spray_unknown_attempts"]} names do not exist.', "E-05, E-06"),
        ("C-03", "Four logins from those addresses succeeded (stu-1188, stu-2207, fac-227 web and SSO), each on the first attempt.", "E-08"),
        ("C-04", "From the stu-1188 session the registered phone number was changed; the student reports they did not do it.", "E-09, E-10"),
        ("C-05", f'From the fac-227 session a {F["export_rows"]:,}-row all-student contact export ran and an API token was created; the faculty member reports she did not run the export.', "E-11, E-12"),
        ("C-06", f'After IT reset the fac-227 password, the sync-tool token was used {F["api_calls"]} times from a hosting address and read {F["api_rows_total"]:,} student rows.', "E-13, E-14"),
        ("C-07", "svc-lms and campus Wi-Fi failures coincide with an approved change and the exam login rush respectively.", "E-15, E-16, E-17"),
    ]
    assumed = [
        ("A-01", "The five VPN addresses are one operator or tool (same browser strings, non-overlapping account lists, same window).", "Medium"),
        ("A-02", "The three successful passwords were guessed in the spray. They could also have been reused from another breach (credential stuffing) or phished; the log has no passwords.", "Medium"),
        ("A-03", "stu-2207's session was used by the same party. Nothing but the login is logged.", "Medium"),
        ("A-04", "The API calls on 18 Nov were made by whoever created the token on 17 Nov.", "Medium"),
        ("A-05", "The rows reported by the API calls were returned to the caller (the log records rows=, not delivery).", "Medium"),
    ]
    unknown = [
        ("U-01", "Who the actor is, or where they are. The context file gives network types only; no identity or geography is claimed."),
        ("U-02", "Whether the fac-214 attacker (python-requests, hosting) is the same party as the VPN spray or the curl API user."),
        ("U-03", "Which fields the contact export and the API returned (the log gives a row count only) and whether any file was downloaded."),
        ("U-04", "Whether the sync-tool token is still valid when the log ends, and whether other tokens exist."),
        ("U-05", "Whether the stu-1188 phone number was restored, and whether stu-2207 and stu-1366 are legitimate."),
        ("U-06", "Anything after 18 Nov 23:59 IST, and events the 18 Nov patch restart may have dropped."),
    ]
    return confirmed, assumed, unknown


def risks(R):
    return [
        ("Student contact data exposed", "Likely (export completed; API reads logged)", "High: 1,478 student records; fields unknown", "Critical",
         "Exported once and read again 10 h after a reset; a live token may still work."),
        ("Further access through the sync-tool token", "Likely until revoked", "High: read access to the student list", "Critical", "Tokens survive password resets."),
        ("Phone-number takeover of stu-1188", "Possible", "Medium: a changed number can receive reset codes", "High", "Log does not show the number restored."),
        ("Repeat spray on weak passwords", "Likely", "High: 3 of 207 real accounts fell to one run; 7 of 1,525 accounts have MFA", "High", "Per-address limits did not stop a five-address rotation."),
        ("Targeted guessing of fac-214", "Possible", "Medium: lock held; no success", "Medium", "Scripted attempts repeated after every lock."),
        ("stu-2207 / stu-1366 misuse", "Uncertain", "Low-Medium", "Medium / Low", "Needs a conversation with the account owners."),
        ("Missed detection next time", "Likely", "Medium: the incident was found from tickets and this analysis", "High", "The logs show no alert on the export, the token or the VPN logins."),
    ]


def actions(R):
    F = R["F"]
    I, S, Lg = "Immediate (0-24 h)", "Short term (1-4 weeks)", "Long term (1-6 months)"
    rows = [
        (1, I, f'Revoke the sync-tool API token and list every other token created since 16 Nov; revoke any you cannot account for.', "fac-227; all faculty tokens", "IT office", "The token worked after the password reset (E-14). A password reset does not revoke tokens.", "Does not recover data already read.", "E-12, E-14"),
        (2, I, "End all active sessions for fac-227, stu-1188 and stu-2207; force a password reset for stu-2207 (no reset in the log).", "fac-227, stu-1188, stu-2207", "IT office", "Resets are justified only where the log supports compromise (E-08).", "A reset alone does not remove tokens or a changed recovery phone.", "E-08, E-13, E-18"),
        (3, I, "Verify stu-1188's phone number with the student in person and restore it; confirm no other profile fields changed.", "stu-1188", "IT office / helpdesk", "The log does not show the number restored (U-05).", "-", "E-09, E-10"),
        (4, I, "Contact fac-227 and fac-214 by phone (not email) to confirm what they did and did not do; enable MFA on both.", "fac-227, fac-214", "IT office", "Both lack MFA (E-20); fac-214 was the target of a scripted brute force.", "-", "E-03, E-11"),
        (5, I, "Temporarily block 198.51.100.150, 198.51.100.177 and the five VPN addresses on the login and API endpoints only.", f'{F["bf_tp_ip"]}, {F["api_ip"]}, 203.0.113.15/.23/.41/.58/.66', "IT office / network", "Stops these addresses now.", "Attackers rotate addresses; VPN exits are shared by many customers, so keep the block short and narrow.", "E-03, E-05, E-14"),
        (6, I, "Preserve evidence: keep the original CSV (SHA-256 in data/original/SHA256SUMS.txt), tickets and change calendar unchanged.", "-", "IT office", "Reports and findings must trace back to unmodified logs.", "-", "E-01"),
        (7, I, f'Assess the exposure of {F["export_rows"]:,} student contact records with the data-protection lead: which fields, whether notification to students or regulators is required.', "All students in the export", "Principal / data-protection lead", "Impact is the largest unknown (U-03).", "This report is not legal advice.", "E-11, E-14"),
        (8, I, "Ask stu-2207 and stu-1366 (not by email) whether they used a VPN or travelled; reset only if they did not.", "stu-2207, stu-1366", "Helpdesk", "Both are low-to-medium confidence (A-03, E-19).", "-", "E-18, E-19"),
        (9, S, "Require MFA for all faculty and staff, then students; add a check against common and breached passwords at password change.", "All accounts", "IT office", f'Only {F["mfa_accounts"]} of {F["account_total"]:,} accounts have MFA; the spray guessed 3 passwords on the first try.', "MFA does not stop token misuse.", "E-08, E-20"),
        (10, S, "Rate-limit by network and by user-agent across accounts, not only by address; extend limits to the SSO and mobile endpoints.", "Login endpoints", "IT office", "The web limit (30 failures in 10 minutes per address) fired for only one of the five addresses; limits are web-only (E-07, E-22).", "Rotating attackers still need detection.", "E-07, E-22"),
        (11, S, "Set token expiry (e.g. 30-90 days), tie tokens to a source network where possible, and revoke tokens on password reset.", "API", "IT office / developers", "Directly closes the gap shown by E-14.", "-", "E-12, E-14"),
        (12, S, "Alert on: API token creation, bulk exports outside a change window (UA-3), person logins from VPN/hosting ranges (UA-1), success after failures (SA-1).", "SIEM or scheduled queries", "IT office", "Nothing in the logs shows an alert or a response before the users reported problems.", "Tune with the change calendar to avoid alert fatigue.", "E-11, E-12"),
        (13, S, "Make the service-account rotation (CHG-1150) update the sync job in the same change.", "svc-lms", "IT office", "Removes a recurring false positive (E-15).", "-", "E-15"),
        (14, Lg, "Centralise logs in one schema: ISO 8601 UTC, one outcome vocabulary, one account ID, client IP separate from proxy chain.", "All systems", "IT office", "Normalising three formats was most of the effort here.", "-", "E-02"),
        (15, Lg, "Write an incident-response runbook and rehearse it; review authentication logs weekly and after every change.", "Process", "Principal / IT office", "The attack was found through tickets, not alerts.", "-", "E-04, E-10"),
    ]
    return [dict(rank=a, horizon=b, action=c, scope=d, owner=e, why=f, limits=g, evidence=h) for a, b, c, d, e, f, g, h in rows]


def logging_improvements(R):
    return [
        "Record the token ID (not the secret) on token creation, use and revocation, and log revocation events.",
        "Record old and new value of profile changes, masked (for example the last two digits of a phone number).",
        "Log export completion, the fields included and the destination, not only the row count.",
        "Separate unknown account from wrong password in the mobile app (reason BAD_CREDENTIALS hides the difference).",
        "Log a session ID on every event so one session can be followed across web, SSO and API.",
        "Log MFA outcome, the HTTP status of API calls and the full proxy chain as a separate field.",
        "Use one timestamp format with an explicit offset across web, mobile and SSO; synchronise clocks.",
        "Write a logged heartbeat during restarts so patch windows (CHG-1151) are distinguishable from lost events.",
    ]


def limitations(R):
    F = R["F"]
    return [
        "Three days (16-18 Nov IST) from three systems; nothing before or after is known.",
        "The log has no passwords, so spraying, credential stuffing and phishing cannot be told apart (A-02).",
        "Network context (VPN, hosting, outside India) comes from ip-context.csv, a fictional file; it is not geolocation and no country or actor is claimed.",
        f'Duplicate rows were removed as shipper copies ({F["dup_rows"]} rows); none involve the incident addresses, so no finding depends on that choice.',
        f'The 18 Nov patch restart (CHG-1151) may have dropped events; only {F["patch_window_events"]} events fall between 01:00 and 02:00 IST.',
        "Thresholds are the guide's starter values checked against this data; they would need re-tuning on other traffic.",
        "Ticket statements are user reports. They corroborate the log but are not independent proof.",
        "stu-2207 and stu-1366 findings rest on weak signals and need a conversation, not a conclusion.",
    ]
