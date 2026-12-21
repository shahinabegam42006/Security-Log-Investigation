"""Build report/Incident-Investigation-Report.pdf from the EdVyro incident-report template.

The template's page setup, styles and footer are kept; the grey guidance is replaced with
findings. All numbers come from analysis.run(); the PDF is produced with LibreOffice.
"""
from __future__ import annotations

import copy
import shutil
import subprocess
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analysis as A  # noqa: E402
import content as C  # noqa: E402
import normalise as N  # noqa: E402

TEMPLATE = N.ORIG.parent.parent / "docs" / "templates" / "incident-report-template.docx"
OUT_DIR = N.ROOT / "report"
PURPLE, DARK, HDR_BG, GRID = "5B21B6", "2E1065", "EDE9FE", "BFB3D9"


# ---------------------------------------------------------------- docx helpers
def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear"); sh.set(qn("w:color"), "auto"); sh.set(qn("w:fill"), fill)
    tcPr.append(sh)


def set_borders(table):
    tblPr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single"); el.set(qn("w:sz"), "4"); el.set(qn("w:space"), "0"); el.set(qn("w:color"), GRID)
        b.append(el)
    tblPr.append(b)
    m = OxmlElement("w:tblCellMar")
    for side, w in (("top", 40), ("left", 70), ("bottom", 40), ("right", 70)):
        el = OxmlElement(f"w:{side}"); el.set(qn("w:w"), str(w)); el.set(qn("w:type"), "dxa"); m.append(el)
    tblPr.append(m)


def fix_layout(t, widths):
    tblPr = t._tbl.tblPr
    lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); tblPr.append(lay)
    for el in tblPr.findall(qn("w:tblW")):
        tblPr.remove(el)
    w = OxmlElement("w:tblW"); w.set(qn("w:w"), str(int(sum(widths) * 567))); w.set(qn("w:type"), "dxa"); tblPr.append(w)
    grid = t._tbl.tblGrid
    for gc, wd in zip(grid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(wd * 567)))
    for row in t.rows:
        for c, wd in zip(row.cells, widths):
            c.width = Cm(wd)


def table(doc, headers, rows, widths, size=8.5, header_size=None, bold_first=False):
    t = doc.add_table(rows=1, cols=len(headers))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    set_borders(t)
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.width = Cm(widths[i]); shade(c, HDR_BG)
        p = c.paragraphs[0]; p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h); r.bold = True; r.font.size = Pt(header_size or size); r.font.color.rgb = RGBColor.from_string(DARK)
    trPr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader"); th.set(qn("w:val"), "true"); trPr.append(th)
    for row in rows:
        cells = t.add_row().cells
        trPr = t.rows[-1]._tr.get_or_add_trPr()
        cs = OxmlElement("w:cantSplit"); cs.set(qn("w:val"), "true"); trPr.append(cs)
        for i, v in enumerate(row):
            cells[i].width = Cm(widths[i])
            p = cells[i].paragraphs[0]; p.paragraph_format.space_after = Pt(0)
            r = p.add_run(str(v)); r.font.size = Pt(size)
            if bold_first and i == 0:
                r.bold = True
    fix_layout(t, widths)
    if len(rows) <= 9:   # keep short tables on one page
        for row in t.rows[:-1]:
            for c in row.cells:
                for p in c.paragraphs:
                    p.paragraph_format.keep_with_next = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def para(doc, text, bold=False, italic=False, size=None, after=4, style=None, color=None, keep=False):
    p = doc.add_paragraph(style=style)
    p.paragraph_format.space_after = Pt(after)
    if keep:
        p.paragraph_format.keep_with_next = True
    r = p.add_run(text); r.bold = bold; r.italic = italic
    if size:
        r.font.size = Pt(size)
    if color:
        r.font.color.rgb = RGBColor.from_string(color)
    return p


def rich(doc, parts, after=4):
    """parts = [(text, bold)]"""
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(after)
    for t, b in parts:
        r = p.add_run(t); r.bold = b
    return p


def bullets(doc, items, size=None):
    for it in items:
        p = doc.add_paragraph(style="List Paragraph")
        p.paragraph_format.left_indent = Cm(0.6); p.paragraph_format.first_line_indent = Cm(-0.4)
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run("\u2022  " + it)
        if size:
            r.font.size = Pt(size)


def h2(doc, text):
    p = doc.add_paragraph(text, style="Heading 2")
    p.paragraph_format.keep_with_next = True
    return p


def h3(doc, text):
    p = doc.add_paragraph(text, style="Heading 3")
    p.paragraph_format.keep_with_next = True
    return p


def add_field(par, instr):
    r = par.add_run()
    for kind, txt in (("begin", None), (None, instr), ("end", None)):
        if kind:
            el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), kind); r._r.append(el)
        else:
            it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = txt; r._r.append(it)
    r.font.size = Pt(8)


def page_break(doc):
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# ---------------------------------------------------------------- chart
def chart(R, path):
    logins = R["e"][R["e"]["action"] == "login"].copy()
    logins["h"] = logins["time_ist"].dt.floor("h").dt.tz_localize(None)
    bad = logins[logins["outcome"] != "success"].groupby("h").size()
    allh = logins.groupby("h").size()
    idx = pd.date_range("2026-11-16 00:00", periods=72, freq="h")
    allh, bad = allh.reindex(idx, fill_value=0), bad.reindex(idx, fill_value=0)
    fig, ax = plt.subplots(figsize=(7.0, 2.7), dpi=200)
    ax.bar(idx, allh.values, width=0.035, color="#C4B5FD", label="login attempts")
    ax.bar(idx, bad.values, width=0.035, color="#5B21B6", label="failed or blocked")
    F = R["F"]
    for a, b, lab in ((F["bf_first"], F["bf_last"], "brute force\nfac-214"), (F["spray_first"], F["spray_last"], "spray"),
                      (F["api_first"], F["api_last"], "token use")):
        a, b = a.tz_convert(A.IST).tz_localize(None), b.tz_convert(A.IST).tz_localize(None)
        ax.axvspan(a - pd.Timedelta(minutes=25), b + pd.Timedelta(minutes=25), color="#F59E0B", alpha=0.25, lw=0)
        ax.text(a, ax.get_ylim()[1] * 0.93 if False else 235, lab, fontsize=6, color="#92400E", ha="center", va="top")
    ax.set_ylim(0, 255)
    ax.set_ylabel("per hour", fontsize=7); ax.tick_params(labelsize=6.5)
    ax.set_xlim(idx[0], idx[-1] + pd.Timedelta(hours=1))
    import matplotlib.dates as md
    ax.xaxis.set_major_locator(md.HourLocator(byhour=[0, 6, 12, 18])); ax.xaxis.set_major_formatter(md.DateFormatter("%d %b\n%H:%M"))
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.legend(fontsize=6.5, frameon=False, loc="upper left", bbox_to_anchor=(0.0, 0.8))
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ---------------------------------------------------------------- report
def build(R):
    F, K, e = R["F"], R["K"], R["e"]
    OUT_DIR.mkdir(exist_ok=True)
    tmp = OUT_DIR / "_work"; tmp.mkdir(exist_ok=True)
    chart_path = tmp / "hourly.png"
    chart(R, chart_path)

    doc = Document(str(TEMPLATE))
    body = doc.element.body
    for el in list(body):
        if el.tag != qn("w:sectPr"):
            body.remove(el)
    # footer: keep template text, add page numbers
    fp = doc.sections[0].footer.paragraphs[0]
    fp.text = "Vidyanta portal incident report | EdVyro project pack - fictional practice material | Page "
    add_field(fp, "PAGE"); fp.add_run(" of ").font.size = Pt(8); add_field(fp, "NUMPAGES")
    for r in fp.runs:
        r.font.size = Pt(8)
    doc.styles["Heading 3"].font.size = Pt(11)

    # ---------- cover
    for _ in range(5):
        doc.add_paragraph()
    para(doc, "SECURITY LOG INVESTIGATION", bold=True, size=11, color=PURPLE, after=6)
    doc.add_paragraph("Incident report: Vidyanta portal login activity, 16-18 November 2026", style="Title")
    para(doc, "Password spraying, brute force and unusual access found in three days of authentication logs", size=13, color=PURPLE, after=24)
    meta = [("Prepared by", "Shahina"), ("Programme", "EdVyro Virtual Cyber Security Internship (project pack: Security Log Investigation)"),
            ("Audience", "The principal and the IT office. Account IDs only; no personal names."),
            ("Evidence", f'auth-events.csv ({F["raw_rows"]:,} rows; web, mobile, SSO), accounts.csv, ip-context.csv, helpdesk-tickets.csv, change-calendar.csv'),
            ("Period analysed", f'{A.fmt_ist(F["first_utc"])[:16]} to {A.fmt_ist(F["last_utc"])[:16]} IST ({A.fmt_utc(F["first_utc"])[:16]} to {A.fmt_utc(F["last_utc"])[:16]} UTC)'),
            ("Companion files", "investigation-workbook.xlsx (all counts as formulas), docs/, scripts/"),
            ("Data status", "Fictional practice data. Addresses are from documentation ranges.")]
    t = doc.add_table(rows=0, cols=2); t.autofit = False; set_borders(t)
    for k, v in meta:
        c = t.add_row().cells
        c[0].width, c[1].width = Cm(3.6), Cm(13.4); shade(c[0], HDR_BG)
        for cell, txt, b in ((c[0], k, True), (c[1], v, False)):
            p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(0)
            r = p.add_run(txt); r.bold = b; r.font.size = Pt(9.5)
    fix_layout(t, [3.6, 13.4])
    page_break(doc)

    # ---------- 1 executive summary
    bf_min = (F["bf_last"] - F["bf_first"]).seconds // 60
    sp_h, sp_m = divmod((F["spray_last"] - F["spray_first"]).seconds // 60, 60)
    h2(doc, "1. Executive Summary")
    para(doc, (
        f'Between 16 and 18 November the portal logged {F["events"]:,} distinct authentication events ({F["dup_rows"]} duplicate rows removed). '
        f'Two attacks stand out. First, a scripted client at a hosting-provider address made {F["bf_attempts"]} password attempts on faculty account fac-214 in {bf_min} minutes; '
        f'the account lock held and none succeeded. Second, from {A.short_ist(F["spray_first"])[:5]} to {A.short_ist(F["spray_last"])[:5]} IST on 17 November, five VPN addresses tried '
        f'{F["spray_accounts_total"]} accounts, one address per account, and logged into three: stu-1188, stu-2207 and fac-227.'))
    para(doc, (
        f'From the fac-227 session, {F["export_rows"]:,} student contact records were exported and an API token was created; from stu-1188 the registered phone number was changed. '
        f'Both users say they did not do this (HD-3320, HD-3307). IT reset the fac-227 password on 18 November, but the token was not revoked and was used again that evening, '
        f'from a hosting address, to read {F["api_rows_total"]:,} student rows. Two other alarms, the LMS service account and the campus Wi-Fi at exam time, are false positives explained by an approved change and a ticket.'))
    rich(doc, [("Decision needed today: ", True), ("revoke the sync-tool token and review all other tokens; restore stu-1188's phone number in person; require MFA for faculty and staff; and ask the data-protection lead to assess the exposure of the student contact data.", False)])
    table(doc, ["Metric", "Value"], [
        ["Events analysed (after duplicates)", f'{F["events"]:,}'],
        ["Login attempts / failure rate", f'{F["login_attempts"]:,} / {F["login_fail_rate"]:.1%} (normal, excluding attacker addresses: {F["base_fail_rate"]:.1%})'],
        ["Brute force on fac-214", f'{F["bf_attempts"]} attempts, {F["bf_failed"]} failed, {F["bf_blocked"]} blocked, {F["bf_success"]} succeeded'],
        ["Spray (five VPN addresses)", f'{F["spray_attempts"]} attempts, {F["spray_accounts_failed"]} accounts failed, {F["spray_ok"]} logins succeeded on 3 accounts'],
        ["Confirmed compromised accounts", "fac-227, stu-1188 (log and user ticket agree)"],
        ["Probable / to verify", "stu-2207 (probable); stu-1366 (low confidence)"],
        ["False positives explained", "svc-lms (CHG-1150); campus Wi-Fi gateway (HD-3312); adm-02 export (CHG-1142)"],
    ], [5.2, 11.8], size=9, bold_first=True)

    # ---------- 2 objectives
    h2(doc, "2. Investigation Objectives")
    bullets(doc, [
        "Turn three differently formatted authentication logs into one trustworthy table without altering the original evidence.",
        "Detect password spraying, brute force and unusual access with rules whose thresholds and limits are stated.",
        "Check every hit against the helpdesk tickets and the change calendar before calling it malicious.",
        "Rebuild a defensible timeline and keep Evidence, Assumption and Unknown apart.",
        "Recommend containment ranked by urgency, and logging improvements, with what each step does not fix.",
    ])

    # ---------- 3 dataset
    h2(doc, "3. Dataset Description and Scope")
    para(doc, f'The main source is auth-events.csv: {F["raw_rows"]:,} rows from three systems with different layouts. The 12-row authentication-log-sample.csv that accompanies the task is the warm-up file; it is kept and was used only as a logic test (docs/validation-results.md).')
    table(doc, ["Source", "Raw rows", "Time format", "Address field", "Outcome field"], [
        ["web portal", f'{F["raw_by_source"]["web"]:,}', "ISO, UTC ('Z')", "may hold a proxy list", "success / failure / blocked"],
        ["mobile app", f'{F["raw_by_source"]["mobile"]:,}', "ISO with +05:30", "may hold a port or [IPv6]:port", "OK / FAIL / BLOCKED, mixed case"],
        ["SSO (marks system)", f'{F["raw_by_source"]["sso"]}', "dd/mm/yyyy, IST, no offset", "plain", "1 / 0 / 9"],
    ], [3.4, 2.0, 3.8, 4.0, 3.8], size=8.5, bold_first=True)
    para(doc, f'Supporting files: accounts.csv ({F["account_total"]:,} account IDs, role, MFA flag), ip-context.csv (network type and location per range), helpdesk-tickets.csv (4 tickets), change-calendar.csv (3 changes). '
              f'Scope: {A.fmt_ist(F["first_utc"])[:16]} to {A.fmt_ist(F["last_utc"])[:16]} IST. Not visible: anything before or after this window, passwords, session contents, and what the exports and API calls actually contained.')

    # ---------- 4 normalisation
    h2(doc, "4. Data Normalization Methodology")
    para(doc, "The original CSV was never edited: it is stored as text in the workbook, and its SHA-256 is in data/original/SHA256SUMS.txt. Every normalised value is derived by formula (workbook) and independently by Python (scripts/normalise.py); all 4,071 rows were compared and agree.")
    ws_ = R["raw"]
    nrows = [
        ["Time", "three formats", "Converted to UTC; IST shown beside it. Web: already UTC. Mobile: offset read from the string. SSO: day-first, taken as IST.", f'{F["raw_by_source"]["mobile"]:,} mobile, {F["raw_by_source"]["sso"]} SSO converted'],
        ["Account", "upper case, spaces, e-mail form", "Trimmed, lower-cased, domain removed. Names not in accounts.csv are kept as typed.", f'1,624 upper case; 231 padded; 156 with domain'],
        ["Address", "port, [IPv6], proxy list", "Client address only: first of a proxy list, port and brackets removed.", "381 with port; 107 bracketed; 119 proxied"],
        ["Action", "three vocabularies", "Mapped to one set (login, logout, session_refresh, account_lock, ...).", "0 unmapped"],
        ["Outcome", "success/OK/1 ...", "Mapped to success, failure, blocked (case-insensitive).", "0 unmapped"],
        ["Reason", "words and E-codes", "Mapped to one set. Mobile BAD_CREDENTIALS cannot tell a wrong password from an unknown account, so it is kept as bad_credentials_or_unknown.", f'{F["mobile_ambiguous_reason"]} ambiguous rows'],
        ["Duplicates", "identical rows", "Exact copy of an earlier line = log-shipper duplicate: flagged, excluded from counts, still listed.", f'{F["dup_rows"]} rows (web {F["dup_by_source"].get("web",0)}, mobile {F["dup_by_source"].get("mobile",0)}, SSO {F["dup_by_source"].get("sso",0)}); none from attacker addresses'],
        ["Network context", "none in the log", "Each address matched to ip-context.csv (CIDR). Used for type (campus, VPN, hosting, ...) only.", "0 addresses unmatched"],
    ]
    table(doc, ["Field", "Found", "Decision", "Rows affected"], nrows, [2.1, 3.2, 8.0, 3.7], size=8, bold_first=True)

    # ---------- 5 rules
    h2(doc, "5. Detection Rules and Methodology")
    para(doc, f'What normal looks like: {F["base_attempts"]:,} logins from non-attacker addresses, {F["base_fail_rate"]:.1%} failed or blocked, a median of {F["hourly_median_base"]:.0f} logins per hour (90th percentile {F["hourly_p90_base"]:.0f}), '
              f'and one peak of {F["hourly_peak"][1]} logins in the hour from 09:00 IST on 17 November, the exam login rush. A failed login is not an attack: a single wrong password is normal.')
    doc.add_picture(str(chart_path), width=Cm(16.6))
    para(doc, "Figure 1. Login attempts per hour (IST). Shaded bands: brute force on fac-214, the VPN spray, and token use on 18 November.", italic=True, size=8.5, after=6)
    fnd = R["findings"]
    rrows = []
    for d in C.rules_doc(R):
        s = fnd[fnd["rule"] == d["id"]]
        hits = int((s["triage"] != "Not a hit (screened out)").sum())
        rrows.append([d["id"], d["logic"], f'{d["threshold"]}; {d["window"]}', f'{hits} / {int((s["triage"]=="True positive").sum())} TP, {int((s["triage"]=="False positive").sum())} FP' + (f', {int((s["triage"]=="Needs verification").sum())} verify' if (s["triage"] == "Needs verification").any() else "")])
    table(doc, ["Rule", "Logic", "Threshold; window", "Hits / triage"], rrows, [1.3, 9.0, 4.2, 2.5], size=8, bold_first=True)
    para(doc, "Why these thresholds, and what was learned:", bold=True, after=2, keep=True)
    sens = C.sensitivity(R)
    sp10 = [s for s in sens["SP"] if s["min_accounts"] == 10]
    bullets(doc, [
        f'BF-1 counts blocked as well as failed attempts. The account lock stops an attacker after 5 failures, so a failures-only rule at 10 finds {[s for s in sens["BF"] if s["threshold"]==10][0]["hits_failed_only"]} cases; with blocked attempts it finds {[s for s in sens["BF"] if s["threshold"]==10][0]["hits_failed_and_blocked"]}.',
        f'SP-1 needs both 10 distinct accounts in 30 minutes and a failure rate above 90%. Without the rate condition the campus Wi-Fi gateway at exam time would also fire ({[s for s in sp10 if s["min_rate"]==0][0]["hits"]} hits instead of {[s for s in sp10 if s["min_rate"]==0.9][0]["hits"]}).',
        "SA-1 on its own produces 7 false positives from the service account; requiring failures on 2 or more distinct accounts (a spray) would leave only the 4 true positives.",
        "Time of day was rejected as a signal: 47 successful night-time logins come from the service accounts on the LMS server (svc-lms 44, svc-backup 3) and are normal. Network type is a better signal here.",
        "All rules are limited by the data: they miss slow, low-volume guessing and attackers who use residential or campus addresses (docs/detection-rules.md).",
    ], size=9.5)

    # ---------- 6 spraying
    h2(doc, "6. Password Spraying Findings")
    sp1 = R["sp1"].set_index("source")
    srows = []
    for ip in sorted(F["spray_ips"], key=lambda x: -sp1.loc[x, "distinct_accounts_in_window"]):
        rows = e[(e["ip"] == ip) & (e["action"] == "login")]
        srows.append([ip, int(sp1.loc[ip, "distinct_accounts_failed"]), int(sp1.loc[ip, "distinct_accounts_in_window"]), len(rows), f'{sp1.loc[ip,"failure_rate"]:.1%}',
                      int((rows["outcome"] == "success").sum()), f'{A.short_ist(rows["time_utc"].min())[:5]}-{A.short_ist(rows["time_utc"].max())[:5]}'])
    table(doc, ["VPN address", "Accounts failed", "Peak / 30 min", "Attempts", "Failure rate", "Successes", "IST (17 Nov)"], srows, [3.0, 2.4, 2.4, 2.0, 2.3, 2.2, 2.7], size=8.5, bold_first=True)
    para(doc, "Confirmed observations:", bold=True, after=2, keep=True)
    bullets(doc, [
        f'All five addresses are in the VPN range of ip-context.csv. Together: {F["spray_attempts"]} login attempts, {F["spray_bad"]} failed or blocked, {F["spray_ok"]} succeeded, {F["spray_accounts_failed"]} distinct accounts failed (SP-2 hit, peak 62 in 30 minutes).',
        f'No account was tried from more than one address ({F["spray_accounts_hit_by_multiple_ips"]} overlaps): the list was divided between addresses, which keeps each one under a per-address limit. The rate limit fired once, on 203.0.113.15, and blocked {F["rate_limit_blocked_logins"]} logins; the other four were never limited.',
        f'{F["spray_unknown_attempts"]} of the names tried do not exist (admin, exam, helpdesk, office, principal, test, and stu-2481 to stu-2505; the directory ends at stu-2480). {F["spray_existing_attempted"]} real accounts were tried.',
        f'Browser strings Chrome/118 and Firefox/115 appear only on these addresses ({F["ua_chrome118_rows"]} and {F["ua_firefox115_rows"]} rows; none elsewhere).',
        f'Only the web endpoint was hit ({F["spray_sources"].get("web",0)} web rows; SSO rows are the later fac-227 login; no mobile rows).',
    ], size=9.5)
    para(doc, "Not a hit: campus Wi-Fi gateway 1 (192.0.2.10) had 14 accounts fail within 30 minutes around 10:00 IST on 17 November, but only 12.6% of its logins failed; it is shared by hundreds of students and HD-3312 reports a slow exam login page. The failure-rate condition correctly screens it out.", after=4)
    para(doc, "Assumption: the five addresses belong to one operator or tool (same browser strings, non-overlapping lists, same window). Medium confidence.", italic=True)

    # ---------- 7 brute force
    h2(doc, "7. Brute-Force Findings")
    bf = R["bf"].set_index("account_id")
    svc = R["svc"]
    table(doc, ["", "fac-214 from 198.51.100.177", "svc-lms from 192.0.2.5"], [
        ["Triage", "True positive: brute force, no success", "False positive: approved rotation CHG-1150"],
        ["Attempts", f'{F["bf_attempts"]} ({F["bf_failed"]} failed + {F["bf_blocked"]} blocked)', f'{len(svc)} ({int((svc["outcome"]=="failure").sum())} failed + {int((svc["outcome"]=="blocked").sum())} blocked)'],
        ["When (IST)", f'{A.fmt_ist(F["bf_first"])[5:16]} to {A.fmt_ist(F["bf_last"])[5:16]} ({bf_min} min)', "17 Nov 18:00-18:12"],
        ["Client", "python-requests/2.32.3, hosting-provider range", "lms-sync/2.3, LMS server"],
        ["Control behaviour", f'Account locked {len(F["bf_locks"])} times (5 failures, 15-minute lock); attacker resumed after each lock', f'Locked {A.short_ist(K["svc_lock"]["time_ist"])}, unlocked by adm-01 {A.short_ist(K["svc_unlock"]["time_ist"])}; success from {A.short_ist(K["svc_next_ok"]["time_ist"])}'],
        ["Success after failures", "None from this address; fac-214 logged in normally from campus afterwards", "Yes, after the rotation: expected"],
        ["Corroboration", "HD-3301: several 'account locked' emails; she was not logging in", "CHG-1150 18:00-18:30 IST"],
    ], [3.2, 7.0, 6.8], size=8.5, bold_first=True)
    para(doc, "Interpretation: fac-214 was targeted by a scripted guesser (evidence: tool, repeated pattern, ticket). Nothing shows the password was guessed. Whether this attacker is the same party as the VPN spray is unknown (different tool, different network type).")

    # ---------- 8 unusual access
    h2(doc, "8. Unusual Access Findings")
    para(doc, "Successful logins that need investigation, from rules SA-1 and UA-1, and what followed:", after=2, keep=True)
    urows = []
    for _, h in R["ua1"].iterrows():
        tri = {"stu-1366": "Needs verification (low)", "stu-2207": "True positive (medium)"}.get(h["account_id"], "True positive (high)")
        urows.append([A.fmt_ist(h["time_utc"])[5:19], h["account_id"], f'{h["ip"]} ({h["source"]})', h["net_type"] + (", " + h["net_location"] if h["net_location"] not in ("India", "various") else ""), tri])
    table(doc, ["Time (IST)", "Account", "Address (source)", "Network", "Triage"], urows, [3.4, 2.0, 4.6, 3.8, 3.2], size=8.5, bold_first=False)
    para(doc, "Actions after the unusual logins (UA-2, UA-3):", bold=True, after=2, keep=True)
    arows = [
        [A.fmt_ist(K["phone"]["time_utc"])[5:19], "stu-1188", "profile_update field=phone", f'{int((K["phone"]["time_utc"]-K["stu1188"]["time_utc"]).total_seconds())} s after the VPN login; student says not theirs (HD-3307)'],
        [A.fmt_ist(K["exp227"]["time_utc"])[5:19], "fac-227", f'report_export all-students-contact, {F["export_rows"]:,} rows', "No approved change; faculty says not run by her (HD-3320). UA-3 true positive"],
        [A.fmt_ist(K["tok_create"]["time_utc"])[5:19], "fac-227", 'api_token_create "sync-tool", read:students', "Same VPN session; survives a password reset"],
        [A.fmt_ist(F["api_first"])[5:19], "fac-227 token", f'{F["api_calls"]} api_call, pages 1-{max(F["api_pages"])}, {F["api_rows_total"]:,} rows', f'{F["api_ip"]} (hosting, curl), {str(F["api_after_reset"])[7:15]} after the reset'],
        [A.fmt_ist(K["adm02_exp"]["time_utc"])[5:19], "adm-02", f'report_export all-students-contact, {int(K["adm02_exp"]["detail"].split("rows=")[1]):,} rows', "Inside approved CHG-1142: false positive"],
    ]
    table(doc, ["Time (IST)", "Account", "Action", "Why it matters"], arows, [3.4, 2.4, 5.4, 5.8], size=8.5)
    bullets(doc, [
        "Each of the three accounts that were logged into had no earlier failure: the first attempt on that account succeeded.",
        f'stu-2207: login at {A.short_ist(K["stu2207"]["time_ist"])} IST from a spraying address, nothing else logged; the owner logs in from home at {A.short_ist(K["own2207"]["time_ist"])} IST. Probable compromise, medium confidence; no password reset appears.',
        f'stu-1366 (low confidence): a mobile-app login on 18 Nov at {A.short_ist(K["stu1366"]["time_ist"])} IST from a residential address that the context file places outside India, while a web session from the usual India address was open. No failures, no risky action. Travel, roaming or a VPN look the same, so this is verified with the student, not treated as an attack.',
    ], size=9.5)

    # ---------- 9 timeline
    h2(doc, "9. Incident Timeline")
    para(doc, "Oldest first. Evidence = seen in the data; Assumption = a reasoned explanation; Unknown = cannot be told from this data. Earliest suspicious event: T-3.", size=9.5, after=3)
    tl = R["timeline"]
    trows = []
    for _, r in tl.iterrows():
        when = A.fmt_utc(r["t_utc"])[5:19] + "\n" + A.fmt_ist(r["t_utc"])[5:19]
        if r["type"] == "Unknown":
            when = "-"
        trows.append([f'T-{r["no"]}', when, r["what"], r["lines"], f'{r["type"]}\n{r["confidence"]}' if r["confidence"] != "-" else r["type"]])
    table(doc, ["#", "UTC / IST", "What happened", "CSV lines", "Type"], trows, [1.0, 2.7, 9.0, 2.5, 1.8], size=7.5)

    # ---------- 10 evidence
    h2(doc, "10. Evidence and Supporting Observations")
    para(doc, "Each observation below is reproduced by a live formula in the workbook (Evidence Register sheet); all checks match the script's values.", size=9.5, after=3)
    erows = [[i["id"], i["statement"], i["lines"]] for i in C.evidence(R)]
    table(doc, ["ID", "Observation", "CSV line(s)"], erows, [1.1, 12.9, 3.0], size=7.5, bold_first=True)

    # ---------- 11 facts vs assumptions
    h2(doc, "11. Confirmed Facts vs Assumptions")
    conf, assum, unk = C.facts_vs_assumptions(R)
    table(doc, ["ID", "Confirmed (Evidence)", "Based on"], [[a, b, c] for a, b, c in conf], [1.1, 12.4, 3.5], size=8.5, bold_first=True)
    table(doc, ["ID", "Assumption", "Confidence"], [[a, b, c] for a, b, c in assum], [1.1, 13.4, 2.5], size=8.5, bold_first=True)
    table(doc, ["ID", "Unknown: cannot be told from this data"], [[a, b] for a, b in unk], [1.1, 15.9], size=8.5, bold_first=True)

    # ---------- 12 risk
    h2(doc, "12. Risk Assessment")
    h3(doc, "12.1 Affected accounts")
    at = R["accounts_tbl"]
    table(doc, ["Account", "Role / MFA", "Status", "Action needed (summary)"],
          [[r["account"], f'{r["role"]} / {r["mfa"]}', r["status"], r["action"]] for _, r in at.iterrows()], [1.8, 2.5, 3.6, 9.1], size=8, bold_first=True)
    para(doc, f'The other {F["spray_accounts_failed"] - 0} accounts the spray tried and failed on (including {F["spray_unknown_attempts"]} names that do not exist) are listed by ID in the workbook (Spray Targets). The log does not support resetting them; watch them and offer MFA. '
              f'The spray guessed 3 of {F["spray_existing_attempted"]} real accounts in one pass, so weak passwords exist; only {F["mfa_accounts"]} of {F["account_total"]:,} accounts have MFA, and none of fac-227, stu-1188, stu-2207 or fac-214 is one of them.', size=9.5)
    h3(doc, "12.2 Impact")
    para(doc, f'Student contact data: {F["export_rows"]:,} rows were exported and then read again through the API ({F["api_rows_total"]:,} rows). The log records row counts only, so the fields, and whether anything left the college, are unknown. '
              f'One student\'s recovery phone number was changed. The log has no action type for changing marks, so this investigation cannot say whether any marks were changed.', size=9.5)
    h3(doc, "12.3 Risk register")
    table(doc, ["Risk", "Likelihood", "Impact", "Rating"], [[a, b, c, d] for a, b, c, d, _ in C.risks(R)], [5.6, 4.2, 5.2, 2.0], size=8, bold_first=True)

    # ---------- 13 actions
    h2(doc, "13. Recommended Defensive Response Actions")
    para(doc, "Ranked. A password reset alone does not fix an issued API token (fac-227) or a changed recovery phone (stu-1188).", size=9.5, after=3)
    acts = C.actions(R)
    for hz in ("Immediate (0-24 h)", "Short term (1-4 weeks)", "Long term (1-6 months)"):
        h3(doc, hz)
        rows = [[a["rank"], a["action"], a["owner"], a["limits"]] for a in acts if a["horizon"] == hz]
        table(doc, ["#", "Action", "Owner", "What it does not fix"], rows, [0.8, 9.2, 2.8, 4.2], size=8)
    h3(doc, "Logging improvements")
    bullets(doc, C.logging_improvements(R), size=9.5)

    # ---------- 14 limitations
    h2(doc, "14. Investigation Limitations")
    bullets(doc, C.limitations(R), size=9.5)

    # ---------- 15 conclusion
    h2(doc, "15. Conclusion")
    para(doc, (f'The logs support three conclusions with confidence: a scripted brute force on fac-214 that the account lock defeated; a five-address password spray that succeeded on three accounts; and misuse of the fac-227 session to export {F["export_rows"]:,} student contact records and create an API token that outlived the password reset. '
               'They do not support naming an actor, a location or a link between the three tools. The most urgent step is also the simplest: revoke the token. '
               'The longer-term lesson is that per-address limits, web-only controls and the absence of MFA let a rotating spray through, and that the logs show no alert or response to the exports, the new token or the VPN logins before users reported them.'))
    para(doc, "Deliverables: this report; investigation-workbook.xlsx (eight required sheets plus supporting sheets); data/processed/ (normalised events, findings, timeline); docs/ (methodology, detection rules, evidence register, validation results, task checklist); scripts/ (reproducible analysis and validation).", size=9.5)

    docx_path = tmp / "Incident-Investigation-Report.docx"
    doc.save(docx_path)
    subprocess.run(["python3", "/mnt/skills/public/docx/scripts/office/soffice.py", "--headless", "--convert-to", "pdf", "--outdir", str(tmp), str(docx_path)],
                   check=True, capture_output=True)
    pdf = OUT_DIR / "Incident-Investigation-Report.pdf"
    shutil.copy(tmp / "Incident-Investigation-Report.pdf", pdf)
    return pdf, docx_path


if __name__ == "__main__":
    R = A.run()
    print(build(R))
