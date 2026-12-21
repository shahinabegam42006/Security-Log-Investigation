"""Normalisation layer for the Vidyanta authentication-log investigation.

The original CSV is never modified: it is read as text (dtype=str) and every
normalised value is derived into a new table that keeps the source line number.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import timedelta, timezone
from pathlib import Path

import pandas as pd

IST = timezone(timedelta(hours=5, minutes=30))
ROOT = Path(__file__).resolve().parent.parent
ORIG = ROOT / "data" / "original"

ACTION_MAP = {
    # web
    "login": "login", "logout": "logout", "session_refresh": "session_refresh",
    "account_lock": "account_lock", "account_unlock": "account_unlock",
    "rate_limit": "rate_limit", "password_reset_request": "password_reset_request",
    "password_reset_complete": "password_reset_complete", "profile_update": "profile_update",
    "report_export": "report_export", "api_token_create": "api_token_create", "api_call": "api_call",
    # mobile
    "LOGIN": "login", "LOGOUT": "logout", "TOKEN_REFRESH": "session_refresh",
    "ACCOUNT_LOCKED": "account_lock", "PWD_RESET_REQ": "password_reset_request",
    "PWD_RESET_DONE": "password_reset_complete", "PROFILE_UPDATE": "profile_update",
    # sso
    "AUTH": "login", "AUTH_END": "logout", "AUTH_LOCK": "account_lock", "EXPORT": "report_export",
}
OUTCOME_MAP = {  # keys are compared in lower case
    "success": "success", "failure": "failure", "blocked": "blocked",
    "ok": "success", "fail": "failure",
    "1": "success", "0": "failure", "9": "blocked",
}
REASON_MAP = {
    "": "",
    "bad_password": "bad_password", "unknown_account": "unknown_account",
    "locked": "locked", "rate_limited": "rate_limited",
    "BAD_CREDENTIALS": "bad_credentials_or_unknown",  # mobile cannot tell the two apart
    "LOCKED": "locked", "RATE_LIMITED": "rate_limited",
    "E101": "bad_password", "E102": "unknown_account", "E105": "locked", "E109": "rate_limited",
}


def parse_time(value: str, source: str) -> pd.Timestamp:
    """Return the event time as a tz-aware UTC Timestamp."""
    value = value.strip()
    if source == "web":      # 2026-11-16T03:30:12Z (already UTC)
        return pd.Timestamp(value).tz_convert("UTC")
    if source == "mobile":   # 2026-11-16T09:00:12+05:30 (own offset)
        return pd.Timestamp(value).tz_convert("UTC")
    if source == "sso":      # 16/11/2026 09:00:12 (IST, day first, no offset)
        ts = pd.to_datetime(value, format="%d/%m/%Y %H:%M:%S")
        return ts.tz_localize(IST).tz_convert("UTC")
    raise ValueError(f"unknown source {source!r}")


def clean_ip(value: str) -> str:
    """Client address only: first of an X-Forwarded-For list, no port, no brackets."""
    first = value.split(",")[0].strip()
    if first.startswith("["):                      # [v6]:port or [v6]
        return first[1:first.index("]")]
    if first.count(":") == 1:                      # v4:port
        return first.split(":")[0]
    return first                                   # plain v4 or bare v6


def clean_account(value: str) -> str:
    return value.strip().split("@")[0].strip().lower()


def load_raw() -> pd.DataFrame:
    raw = pd.read_csv(ORIG / "auth-events.csv", dtype=str, keep_default_na=False)
    raw.insert(0, "src_line", raw.index + 2)       # CSV line number; header is line 1
    return raw


def build_events(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return (all events incl. duplicate flag, list of dropped duplicate rows)."""
    cols = [c for c in raw.columns if c != "src_line"]
    dup = raw.duplicated(subset=cols, keep="first")
    ev = pd.DataFrame({
        "src_line": raw["src_line"],
        "time_utc": [parse_time(t, s) for t, s in zip(raw["event_time"], raw["source"])],
        "source": raw["source"],
        "account_id": raw["account"].map(clean_account),
        "ip": raw["src_ip"].map(clean_ip),
        "action": raw["action"].map(ACTION_MAP),
        "outcome": raw["outcome"].str.lower().map(OUTCOME_MAP),
        "reason": raw["reason"].map(REASON_MAP),
        "user_agent": raw["user_agent"],
        "detail": raw["detail"],
        "is_duplicate": dup,
    })
    ev["time_ist"] = ev["time_utc"].dt.tz_convert(IST)
    return ev, raw[dup]


def add_network_context(ev: pd.DataFrame) -> pd.DataFrame:
    nets = pd.read_csv(ORIG / "ip-context.csv", dtype=str, keep_default_na=False)
    table = [(ipaddress.ip_network(n), l, t, w) for n, l, t, w in
             zip(nets["network"], nets["label"], nets["type"], nets["location"])]

    def lookup(ip):
        a = ipaddress.ip_address(ip)
        for net, label, kind, where in table:
            if a.version == net.version and a in net:
                return label, kind, where
        return "unknown", "unknown", "unknown"

    ev = ev.copy()
    ev["net_label"], ev["net_type"], ev["net_location"] = zip(*ev["ip"].map(lookup))
    return ev


if __name__ == "__main__":
    same = pd.Timestamp("2026-11-16T03:30:12Z")
    assert parse_time("2026-11-16T03:30:12Z", "web") == same
    assert parse_time("2026-11-16T09:00:12+05:30", "mobile") == same
    assert parse_time("16/11/2026 09:00:12", "sso") == same
    assert clean_ip("203.0.113.41") == "203.0.113.41"
    assert clean_ip("198.51.100.23:51514") == "198.51.100.23"
    assert clean_ip("203.0.113.41, 192.0.2.30") == "203.0.113.41"
    assert clean_ip("2001:db8:4f00:2c1::51") == "2001:db8:4f00:2c1::51"
    assert clean_ip("[2001:db8:4f00:2c1::51]:443") == "2001:db8:4f00:2c1::51"
    assert clean_account(" STU-1043 ") == "stu-1043"
    assert clean_account("fac-227@vidyanta.example") == "fac-227"
    print("normalisation self-checks OK")
