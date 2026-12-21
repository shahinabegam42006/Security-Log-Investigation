"""Run the full analysis and write the processed data files.

Usage (from the repository root):  python scripts/investigate.py
Inputs : data/original/*.csv (never modified)
Outputs: data/processed/*.csv
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analysis as A  # noqa: E402
import normalise as N  # noqa: E402

OUT = N.ROOT / "data" / "processed"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    R = A.run()
    ev = R["ev_all"].copy()
    ev["time_utc"] = ev["time_utc"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    ev["time_ist"] = ev["time_ist"].dt.strftime("%Y-%m-%dT%H:%M:%S+05:30")
    ev["is_duplicate"] = ev["is_duplicate"].astype(int)
    cols = ["src_line", "time_utc", "time_ist", "source", "account_id", "ip", "action", "outcome", "reason",
            "net_label", "net_type", "net_location", "user_agent", "detail", "is_duplicate"]
    ev[cols].to_csv(OUT / "normalised-events.csv", index=False)

    f = R["findings"].copy()
    for c in ("start", "end"):
        f[c] = f[c].map(A.fmt_utc)
    f.drop(columns=[c for c in ("ip", "account") if c in f.columns]).to_csv(OUT / "detection-findings.csv", index=False)

    t = R["timeline"].copy()
    t["t_ist"] = t["t_utc"].map(A.fmt_ist)
    t["t_utc"] = t["t_utc"].map(A.fmt_utc)
    t["t_end"] = t["t_end"].map(lambda x: "" if pd.isna(x) else A.fmt_utc(x))
    t.to_csv(OUT / "incident-timeline.csv", index=False)
    R["accounts_tbl"].to_csv(OUT / "affected-accounts.csv", index=False)
    R["tickets_match"].to_csv(OUT / "tickets-and-changes-matched.csv", index=False)
    sp = R["spray"].sort_values("time_utc").drop_duplicates("account_id")[["account_id", "ip"]]
    sp.to_csv(OUT / "spray-targets.csv", index=False)
    F = R["F"]
    print(f'rows={F["raw_rows"]} duplicates={F["dup_rows"]} events={F["events"]} findings={len(f)} timeline={len(t)}')


if __name__ == "__main__":
    main()
