# Evidence register

CSV line numbers count the header as line 1, so they equal the row number in the workbook's *Original Authentication Logs* sheet. In the workbook each countable fact has a live formula that recomputes it.

## Evidence

| ID | Observation | Source | CSV line(s) / ticket | Supports |
|---|---|---|---|---|
| E-01 | The CSV holds 4,071 data rows (2,291 web, 1,624 mobile, 156 SSO); 50 are exact duplicates of an earlier line, leaving 4,021 events. | auth-events.csv | all | T-1, All |
| E-02 | After conversion to UTC the log runs from 2026-11-15 18:30:20 to 2026-11-18 18:29:43 UTC (2026-11-16 00:00:20 to 2026-11-18 23:59:43 IST). The three time formats were checked on the official worked example (same instant). | auth-events.csv; guides/log-sources.md | 1-4072 | T-1, All |
| E-03 | 183 login attempts on fac-214 from 198.51.100.177 (hosting range, python-requests/2.32.3): 20 failed, 163 blocked, 0 succeeded; first 2026-11-16 18:10:07Z, last 2026-11-16 19:04:51Z; 4 account_lock rows. | auth-events.csv; ip-context.csv | 1017-1225 (183 rows) | F-01, T-3..T-4, T-27 |
| E-04 | HD-3301: fac-214 received several 'account locked' emails around midnight and says she was not trying to log in. | helpdesk-tickets.csv | HD-3301 | F-01, T-5 |
| E-05 | Five VPN exit addresses made 239 login attempts in 125 minutes (2026-11-16 20:35:10Z to 2026-11-16 22:40:23Z): 235 failed/blocked and 4 succeeded; 235 distinct accounts failed, none from more than one address. Browser strings Chrome/118 and Firefox/115 appear on these addresses only (180 and 63 rows; 0 elsewhere). | auth-events.csv; ip-context.csv | 1244-1498 (239 rows) | F-03..F-06, F-08..F-09, T-6, T-15, T-27 |
| E-06 | 31 of the failed attempts used account names that do not exist (admin, exam, helpdesk, office, principal, test and stu-2481 to stu-2505; the directory ends at stu-2480). All came from the VPN addresses. | auth-events.csv; accounts.csv | 31 rows | F-03..F-06, F-08..F-09, T-6 |
| E-07 | The per-address rate limit (30 failures in 10 minutes, web only) fired once, on 203.0.113.15 at 2026-11-16 20:38:43Z (4 logins blocked). The other four addresses were never limited. | auth-events.csv | 1275 | F-03..F-06, F-08, T-7 |
| E-08 | Four logins succeeded from spraying addresses, each the first attempt on its account: stu-1188 (line 1302), stu-2207 (line 1366), fac-227 web (line 1397) and fac-227 SSO (line 1408). | auth-events.csv | 1302, 1366, 1397, 1408 | F-10..F-13, F-21..F-24, T-8..T-9, T-11..T-12 |
| E-09 | stu-1188 registered phone number changed (field=phone) at 02:32:59 IST, 118 s after the VPN login; logout at line 1309. | auth-events.csv | 1306, 1309 | F-26, T-10 |
| E-10 | HD-3307: student reports the phone number was changed and says they reset the password at 09:12. The log shows the reset request (line 1630) and completion (line 1636) in the mobile app at 09:10:02 and 09:12:47 IST. No row shows the phone number restored. | helpdesk-tickets.csv; auth-events.csv | 1630, 1636 | F-26, T-17..T-18 |
| E-11 | fac-227 exported report=all-students-contact rows=1478 via SSO at 03:26:04 IST on 17 Nov from the VPN address. HD-3320: she received an "export complete" email at 3:26 am and says she did not run a report. | auth-events.csv; helpdesk-tickets.csv | 1413 | F-27, F-31, T-13, T-21 |
| E-12 | An API token named sync-tool (scope read:students) was created by fac-227 at 03:30:59 IST from the VPN address, in the same session as the export. log-sources.md states tokens do not expire and are not revoked when a password changes. | auth-events.csv; guides/log-sources.md | 1423 | F-28, T-14, T-26 |
| E-13 | IT (adm-01) completed a password reset on fac-227 at 11:05:20 IST on 18 Nov (HD-3320 note agrees). The owner then logged in from campus Wi-Fi (line 3282). No row revokes the token. | auth-events.csv; helpdesk-tickets.csv | 3278, 3282 | T-22..T-23 |
| E-14 | 15 api_call rows with token=sync-tool from 198.51.100.150 (hosting range, curl/8.11.1) between 21:47:05 and 21:51:51 IST on 18 Nov, pages 1-15 of /api/v2/students, rows returned summing to 1,478, 10:41:45 after the password reset. | auth-events.csv | 3929-3948 (15 rows) | F-29, T-25..T-26, T-28 |
| E-15 | 13 failed/blocked svc-lms logins from the LMS server (192.0.2.5, lms-sync/2.3) between 18:00:20 and 18:12:20 IST on 17 Nov; account locked at line 2626, unlocked by adm-01 at line 2643; CHG-1150 (password rotation) covers 18:00-18:30 IST. | auth-events.csv; change-calendar.csv | 2614-2640 (13 rows) | F-02, F-14..F-20, T-20 |
| E-16 | Campus Wi-Fi gateway 1 (192.0.2.10) had 33 failed logins over three days against 261 attempts; 14 distinct accounts failed within 30 minutes around 10:00 IST on 17 Nov. HD-3312 reports a slow exam login page. | auth-events.csv; helpdesk-tickets.csv; ip-context.csv | 1731-2027 (25 rows) | F-07, T-19 |
| E-17 | adm-02 exported the same all-students-contact report (1,478 rows) at 11:05:40 IST on 16 Nov from the IT office, inside approved change CHG-1142 (10:30-12:00 IST). | auth-events.csv; change-calendar.csv | 294 | F-30, T-2 |
| E-18 | stu-2207 logged in from the VPN address at 03:01:52 IST (line 1366). No profile change, export, token or logout follows. The account then logs in from home broadband at 08:15:51 IST (line 1562). No password reset appears for this account. | auth-events.csv | 1366, 1562 | T-11, T-16 |
| E-19 | stu-1366 logged in through the mobile app at 19:20:48 IST on 18 Nov from 203.0.113.200, a residential range the context file places outside India, while a web session from 192.0.2.171 (India) was open until 19:30:02. Two session refreshes follow; no failures and no high-risk action. | auth-events.csv; ip-context.csv | 3747, 3719 | F-25, T-24 |
| E-20 | Controls in place: account lock after 5 failures (fired 4x on fac-214), a web-only rate limit (fired once), and MFA on 7 of 1,525 accounts. fac-214, fac-227, stu-1188 and stu-2207 have no MFA. | accounts.csv; guides/log-sources.md | - | Risk, actions |
| E-21 | The attacking address 198.51.100.177 never produced a success; fac-214 logged in normally from campus (line 1635) after the attempts. No evidence of compromise for fac-214. | auth-events.csv | 1635 | F-01 |
| E-22 | The spray touched only the web login endpoint (242 web rows, 2 SSO rows, 0 mobile rows from these addresses). Mobile and SSO have no per-address limit. | auth-events.csv; guides/log-sources.md | - | Actions, limitations |
| E-23 | 60 mobile failures carry reason BAD_CREDENTIALS, which cannot separate a wrong password from an unknown account; they are kept as bad_credentials_or_unknown. | auth-events.csv; guides/log-sources.md | - | Limitations |

## Findings

| ID | Rule | Entity | Triage | Confidence | CSV lines | Evidence |
|---|---|---|---|---|---|---|
| F-01 | BF-1 | fac-214 <- 198.51.100.177 | True positive | High | 1017-1225 (183 rows) | E-03, E-04, E-21 |
| F-02 | BF-1 | svc-lms <- 192.0.2.5 | False positive | High | 2614-2640 (13 rows) | E-15 |
| F-03 | SP-1 | 203.0.113.15 | True positive | High | 1244-1495 (82 rows) | E-05, E-06, E-07 |
| F-04 | SP-1 | 203.0.113.58 | True positive | High | 1295-1498 (43 rows) | E-05, E-06, E-07 |
| F-05 | SP-1 | 203.0.113.41 | True positive | High | 1283-1497 (42 rows) | E-05, E-06, E-07 |
| F-06 | SP-1 | 203.0.113.66 | True positive | High | 1284-1493 (44 rows) | E-05, E-06, E-07 |
| F-07 | SP-1 | 192.0.2.10 | Not a hit (screened out) | High | 1731-2027 (25 rows) | E-16 |
| F-08 | SP-1 | 203.0.113.23 | True positive | High | 1282-1486 (28 rows) | E-05, E-06, E-07 |
| F-09 | SP-2 | Commercial VPN exit nodes (fictional) | True positive | High | 1244-1498 (239 rows) | E-05, E-06 |
| F-10 | SA-1 | stu-1188 <- 203.0.113.23 (web) | True positive | High | 1302 | E-08 |
| F-11 | SA-1 | stu-2207 <- 203.0.113.41 (web) | True positive | Medium | 1366 | E-08 |
| F-12 | SA-1 | fac-227 <- 203.0.113.58 (web) | True positive | High | 1397 | E-08 |
| F-13 | SA-1 | fac-227 <- 203.0.113.58 (sso) | True positive | High | 1408 | E-08 |
| F-14 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2644 | E-15 |
| F-15 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2651 | E-15 |
| F-16 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2681 | E-15 |
| F-17 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2696 | E-15 |
| F-18 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2716 | E-15 |
| F-19 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2737 | E-15 |
| F-20 | SA-1 | svc-lms <- 192.0.2.5 (web) | False positive | High | 2755 | E-15 |
| F-21 | UA-1 | stu-1188 <- 203.0.113.23 (web) | True positive | High | 1302 | E-08 |
| F-22 | UA-1 | stu-2207 <- 203.0.113.41 (web) | True positive | Medium | 1366 | E-08 |
| F-23 | UA-1 | fac-227 <- 203.0.113.58 (web) | True positive | High | 1397 | E-08 |
| F-24 | UA-1 | fac-227 <- 203.0.113.58 (sso) | True positive | High | 1408 | E-08 |
| F-25 | UA-1 | stu-1366 <- 203.0.113.200 (mobile) | Needs verification | Low | 3747 | E-19 |
| F-26 | UA-2 | stu-1188: profile_update <- 203.0.113.23 | True positive | High | 1306 | E-09, E-10 |
| F-27 | UA-2 | fac-227: report_export <- 203.0.113.58 | True positive | High | 1413 | E-11 |
| F-28 | UA-2 | fac-227: api_token_create <- 203.0.113.58 | True positive | High | 1423 | E-12 |
| F-29 | UA-2 | fac-227: api_call <- 198.51.100.150 | True positive | Medium | 3929-3948 (15 rows) | E-14 |
| F-30 | UA-3 | adm-02: all-students-contact (1,478 rows) | False positive | High | 294 | E-17 |
| F-31 | UA-3 | fac-227: all-students-contact (1,478 rows) | True positive | High | 1413 | E-11 |

## Confirmed facts

| ID | Statement | Evidence |
|---|---|---|
| C-01 | 183 login attempts on fac-214 came from one hosting-range address with a scripted client; none succeeded. | E-03, E-21 |
| C-02 | Five VPN-range addresses tried 238 accounts in about two hours, each account from one address; 31 names do not exist. | E-05, E-06 |
| C-03 | Four logins from those addresses succeeded (stu-1188, stu-2207, fac-227 web and SSO), each on the first attempt. | E-08 |
| C-04 | From the stu-1188 session the registered phone number was changed; the student reports they did not do it. | E-09, E-10 |
| C-05 | From the fac-227 session a 1,478-row all-student contact export ran and an API token was created; the faculty member reports she did not run the export. | E-11, E-12 |
| C-06 | After IT reset the fac-227 password, the sync-tool token was used 15 times from a hosting address and read 1,478 student rows. | E-13, E-14 |
| C-07 | svc-lms and campus Wi-Fi failures coincide with an approved change and the exam login rush respectively. | E-15, E-16, E-17 |

## Assumptions

| ID | Statement | Confidence |
|---|---|---|
| A-01 | The five VPN addresses are one operator or tool (same browser strings, non-overlapping account lists, same window). | Medium |
| A-02 | The three successful passwords were guessed in the spray. They could also have been reused from another breach (credential stuffing) or phished; the log has no passwords. | Medium |
| A-03 | stu-2207's session was used by the same party. Nothing but the login is logged. | Medium |
| A-04 | The API calls on 18 Nov were made by whoever created the token on 17 Nov. | Medium |
| A-05 | The rows reported by the API calls were returned to the caller (the log records rows=, not delivery). | Medium |

## Unknowns

| ID | Statement |
|---|---|
| U-01 | Who the actor is, or where they are. The context file gives network types only; no identity or geography is claimed. |
| U-02 | Whether the fac-214 attacker (python-requests, hosting) is the same party as the VPN spray or the curl API user. |
| U-03 | Which fields the contact export and the API returned (the log gives a row count only) and whether any file was downloaded. |
| U-04 | Whether the sync-tool token is still valid when the log ends, and whether other tokens exist. |
| U-05 | Whether the stu-1188 phone number was restored, and whether stu-2207 and stu-1366 are legitimate. |
| U-06 | Anything after 18 Nov 23:59 IST, and events the 18 Nov patch restart may have dropped. |
