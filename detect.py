"""Detection rules for the Vidyanta authentication-log investigation.

Every rule is a plain function that returns its hits as a DataFrame so the
logic can be re-run, tuned and checked against the source rows.
Thresholds live in RULE_PARAMS so documentation and code cannot drift apart.
"""
from __future__ import annotations

import pandas as pd

RULE_PARAMS = {
    "BF-1": dict(threshold=10, window="10min"),
    "SP-1": dict(min_accounts=10, window="30min", min_failure_rate=0.90),
    "SP-2": dict(min_accounts=10, window="30min", min_failure_rate=0.90),
    "SA-1": dict(lookback="2h"),
    "UA-1": dict(risky_types=("vpn", "hosting"), risky_locations=("outside India", "various")),
    "UA-2": dict(actions=("profile_update", "report_export", "api_token_create", "api_call"), window="2h"),
}

HUMAN_PREFIXES = ("stu-", "fac-", "adm-")


def active(ev: pd.DataFrame) -> pd.DataFrame:
    """Events with the shipper duplicates removed (first copy kept)."""
    return ev[~ev["is_duplicate"]].sort_values(["time_utc", "src_line"]).reset_index(drop=True)


def _bad_logins(ev):
    return ev[(ev["action"] == "login") & (ev["outcome"] != "success")]


def _window_max_distinct(g: pd.DataFrame, key: str, window: str):
    """Max number of distinct `key` values inside any sliding window; returns (max, start, end)."""
    g = g.sort_values("time_utc")
    times = g["time_utc"].tolist()
    keys = g[key].tolist()
    w = pd.Timedelta(window)
    best = (0, None, None)
    j = 0
    from collections import Counter
    cnt = Counter()
    for i, (t, k) in enumerate(zip(times, keys)):
        cnt[k] += 1
        while t - times[j] > w:
            cnt[keys[j]] -= 1
            if cnt[keys[j]] == 0:
                del cnt[keys[j]]
            j += 1
        if len(cnt) > best[0]:
            best = (len(cnt), times[j], t)
    return best


def brute_force(ev, threshold=10, window="10min"):
    """BF-1: >= threshold failed OR blocked logins on ONE account from ONE address inside the window.

    Blocked attempts are counted on purpose: the account lock stops an attacker after 5 failures,
    so a failures-only rule could never reach 10 inside 10 minutes.
    """
    tried = _bad_logins(ev).sort_values("time_utc")
    rows = []
    w = pd.Timedelta(window)
    for (acct, ip), g in tried.groupby(["account_id", "ip"]):
        t = g["time_utc"].tolist()
        best, j = 0, 0
        for i in range(len(t)):
            while t[i] - t[j] > w:
                j += 1
            best = max(best, i - j + 1)
        if best >= threshold:
            rows.append(dict(rule="BF-1", account_id=acct, ip=ip, attempts=len(g),
                             failed=int((g["outcome"] == "failure").sum()),
                             blocked=int((g["outcome"] == "blocked").sum()),
                             peak_in_window=best,
                             first_utc=g["time_utc"].min(), last_utc=g["time_utc"].max(),
                             first_line=int(g["src_line"].min()), last_line=int(g["src_line"].max()),
                             net_type=g["net_type"].iloc[0], user_agent=g["user_agent"].iloc[0]))
    return pd.DataFrame(rows)


def spraying(ev, min_accounts=10, window="30min", min_failure_rate=0.90, by="ip"):
    """SP-1 (by='ip') / SP-2 (by='net_label'): one source (address or network group) fails on
    >= min_accounts DISTINCT accounts inside the window AND its overall login failure rate is
    above min_failure_rate (the condition that screens out shared campus Wi-Fi)."""
    logins = ev[ev["action"] == "login"]
    rows = []
    for src, g_all in logins.groupby(by):
        bad = g_all[g_all["outcome"] != "success"]
        if bad.empty:
            continue
        n_acc, start, end = _window_max_distinct(bad, "account_id", window)
        att = len(g_all)
        fails = len(bad)
        rate = fails / att
        rows.append(dict(source=src, distinct_accounts_in_window=n_acc, window_start_utc=start, window_end_utc=end,
                         attempts=att, failed_or_blocked=fails, failure_rate=round(rate, 4),
                         distinct_accounts_failed=bad["account_id"].nunique(),
                         first_utc=bad["time_utc"].min(), last_utc=bad["time_utc"].max(),
                         net_type=g_all["net_type"].iloc[0]))
    t = pd.DataFrame(rows)
    t["meets_account_count"] = t["distinct_accounts_in_window"] >= min_accounts
    t["meets_failure_rate"] = t["failure_rate"] > min_failure_rate
    t["hit"] = t["meets_account_count"] & t["meets_failure_rate"]
    return t.sort_values("distinct_accounts_in_window", ascending=False).reset_index(drop=True)


def success_after_failures(ev, suspicious_ips, lookback="2h"):
    """SA-1: a successful login from an address that, within the previous `lookback`, had
    failed/blocked logins and was already flagged by a spraying or brute-force rule."""
    lb = pd.Timedelta(lookback)
    bad = _bad_logins(ev)
    rows = []
    succ = ev[(ev["action"] == "login") & (ev["outcome"] == "success") & ev["ip"].isin(suspicious_ips)]
    for _, s in succ.iterrows():
        prior = bad[(bad["ip"] == s["ip"]) & (bad["time_utc"] < s["time_utc"]) &
                    (bad["time_utc"] >= s["time_utc"] - lb)]
        if len(prior):
            rows.append(dict(rule="SA-1", src_line=int(s["src_line"]), time_utc=s["time_utc"],
                             account_id=s["account_id"], ip=s["ip"], source=s["source"], net_type=s["net_type"],
                             prior_failures_from_ip=len(prior),
                             prior_distinct_accounts=prior["account_id"].nunique(),
                             first_prior_utc=prior["time_utc"].min(),
                             account_failed_before=bool((prior["account_id"] == s["account_id"]).any())))
    return pd.DataFrame(rows)


def unusual_access(ev, risky_types=("vpn", "hosting"), risky_locations=("outside India", "various")):
    """UA-1: successful login by a human account from a risky network (VPN or hosting range, or a
    location outside India). Network context comes from ip-context.csv, never from guessing."""
    m = (ev["action"] == "login") & (ev["outcome"] == "success") & \
        (ev["net_type"].isin(risky_types) | ev["net_location"].isin(risky_locations)) & \
        ev["account_id"].str.startswith(HUMAN_PREFIXES)
    cols = ["src_line", "time_utc", "time_ist", "source", "account_id", "ip", "net_type", "net_location", "user_agent"]
    return ev[m][cols].reset_index(drop=True)


def risky_actions(ev, ua1_hits, actions=("profile_update", "report_export", "api_token_create", "api_call"),
                  window="2h"):
    """UA-2: a high-risk action (profile change, report export, API token or API call) either
    (a) from a risky network, or (b) by an account within `window` after a UA-1 login."""
    w = pd.Timedelta(window)
    a = ev[ev["action"].isin(actions)].copy()
    risky_net = a["net_type"].isin(("vpn", "hosting")) | a["net_location"].isin(("outside India", "various"))
    after = pd.Series(False, index=a.index)
    for _, h in ua1_hits.iterrows():
        after |= (a["account_id"] == h["account_id"]) & (a["time_utc"] >= h["time_utc"]) & (a["time_utc"] <= h["time_utc"] + w)
    a["from_risky_network"] = risky_net
    a["within_window_after_ua1"] = after
    out = a[risky_net | after]
    return out[["src_line", "time_utc", "time_ist", "source", "account_id", "ip", "net_type", "action", "detail",
                "user_agent", "from_risky_network", "within_window_after_ua1"]].reset_index(drop=True)
