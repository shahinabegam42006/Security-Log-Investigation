# Detection rules

Parameters live in `scripts/detect.py` (`RULE_PARAMS`); this file, the workbook and the report are generated from them. Hit counts are from the data.

## BF-1: Brute force

- **Logic:** Failed OR blocked password logins on ONE account from ONE address.
- **Fields:** time_utc, account_id, ip, action, outcome
- **Threshold:** 10 or more
- **Window:** 10 minutes
- **Hit unit:** account + address pair
- **Why this threshold:** Starter threshold from the EdVyro guide. Blocked attempts are counted because the account lock stops an attacker after 5 failures, so a failures-only count could never reach 10 in 10 minutes (see sensitivity table).
- **Expected false positives:** A service account still using an old password after a rotation (CHG-1150); a user retrying after a change.
- **Limitations:** Misses guessing spread over many addresses or kept below 10 per 10 minutes. The lock itself can be abused to lock out a real user.
- **Result:** 2 hits: 1 true positive, 1 false positive, 0 needs verification

## SP-1: Password spraying (one address)

- **Logic:** One address fails on many DISTINCT accounts in a short window AND almost every login from it fails.
- **Fields:** time_utc, ip, account_id, action, outcome
- **Threshold:** 10 distinct accounts and failure rate above 90%
- **Window:** 30 minutes
- **Hit unit:** source address
- **Why this threshold:** Spraying touches many accounts a few times, so distinct accounts is the signal. The failure-rate condition removes shared campus Wi-Fi, where hundreds of real students share one address and most logins succeed.
- **Expected false positives:** Campus gateways at exam login time (fails the 90% condition).
- **Limitations:** Low-and-slow sprays under 10 accounts per 30 minutes; attackers who mix in successful logins to lower the rate; mobile app cannot separate unknown accounts from wrong passwords.
- **Result:** 5 hits: 5 true positive, 0 false positive, 0 needs verification; 1 candidate screened out

## SP-2: Password spraying (network group)

- **Logic:** Same test as SP-1 but the source is a whole network from ip-context.csv, because sprays rotate across addresses.
- **Fields:** as SP-1 + net_label
- **Threshold:** as SP-1
- **Window:** 30 minutes
- **Hit unit:** network group
- **Why this threshold:** Catches a spray that stays under the per-address threshold by rotating addresses in one range.
- **Expected false positives:** A large shared network with a very high failure rate (none seen here).
- **Limitations:** Needs trustworthy network context; attackers can rotate across unrelated ranges.
- **Result:** 1 hits: 1 true positive, 0 false positive, 0 needs verification

## SA-1: Success after failures

- **Logic:** A successful login from an address already flagged by BF-1 or SP-1 that had failed/blocked logins in the previous 2 hours.
- **Fields:** time_utc, ip, account_id, outcome
- **Threshold:** 1 success after 1 or more failures
- **Window:** 2 hours
- **Hit unit:** login event
- **Why this threshold:** The highest-value signal: it separates a spray that failed from one that got in.
- **Expected false positives:** The service account's own success after a rotation (prior failures come from only 1 account, not a spray).
- **Limitations:** Misses a success from a different address, or later than 2 hours; depends on BF-1/SP-1 flagging the address first.
- **Result:** 11 hits: 4 true positive, 7 false positive, 0 needs verification

## UA-1: Unusual access

- **Logic:** Successful login by a person account (stu/fac/adm) from a VPN or hosting range, or from a location outside India, per ip-context.csv.
- **Fields:** time_utc, account_id, ip, net_type, net_location
- **Threshold:** 1 event
- **Window:** none
- **Hit unit:** login event
- **Why this threshold:** Network type is a stronger signal than time of day: night logins from service accounts on the LMS server (svc-lms, svc-backup) are normal here.
- **Expected false positives:** Students or staff legitimately using a VPN or travelling.
- **Limitations:** Relies on the accuracy of ip-context.csv. An attacker on a residential, mobile or campus address is not seen. Weak on its own, so low confidence unless corroborated.
- **Result:** 5 hits: 4 true positive, 0 false positive, 1 needs verification

## UA-2: High-risk action

- **Logic:** A profile change, report export, API token creation or API call from a risky network, or within 2 hours after a UA-1 login by the same account.
- **Fields:** time_utc, account_id, ip, action, detail
- **Threshold:** 1 burst
- **Window:** 2 hours after UA-1
- **Hit unit:** burst (same account, address, action)
- **Why this threshold:** Shows what an intruder did, not just that they got in. Repeated rows by the same account, address and action are one burst.
- **Expected false positives:** Staff using the API or exporting from a VPN (none seen).
- **Limitations:** Only actions the log records; token use after a password reset is caught only because the address is a hosting range.
- **Result:** 4 hits: 4 true positive, 0 false positive, 0 needs verification

## UA-3: Bulk data export

- **Logic:** A report export of at least 500 rows that is not inside an approved change window in change-calendar.csv.
- **Fields:** time_ist, account_id, action, detail rows=
- **Threshold:** 500 rows
- **Window:** approved change window
- **Hit unit:** export event
- **Why this threshold:** The largest ordinary class-marks export in the log is 120 rows; the contact export is 1,478. 500 sits well between them.
- **Expected false positives:** Approved exports such as CHG-1142 (monthly contact export for the exam cell).
- **Limitations:** Threshold is chosen from three days of data; slow exports in small chunks would be missed.
- **Result:** 2 hits: 1 true positive, 1 false positive, 0 needs verification

## Sensitivity (computed, not typed)

### BF-1 threshold

| Threshold | Hits (failed + blocked) | Hits (failed only) |
|---|---|---|
| 5 | 2 | 2 |
| 10 | 2 | 0 |
| 15 | 1 | 0 |

With failures only, the account lock (5 failures) stops an attacker before 10 is reached, so counting blocked attempts is necessary.

### SP-1 thresholds

| Min accounts / 30 min | Min failure rate | Hits | Campus false positives | Addresses |
|---|---|---|---|---|
| 5 | 0.5 | 5 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 203.0.113.23 |
| 5 | 0.9 | 5 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 203.0.113.23 |
| 5 | none | 8 | 3 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 192.0.2.10, 203.0.113.23, 192.0.2.12, 192.0.2.11 |
| 10 | 0.5 | 5 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 203.0.113.23 |
| 10 | 0.9 | 5 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 203.0.113.23 |
| 10 | none | 6 | 1 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 192.0.2.10, 203.0.113.23 |
| 14 | 0.5 | 4 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66 |
| 14 | 0.9 | 4 | 0 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66 |
| 14 | none | 5 | 1 | 203.0.113.15, 203.0.113.58, 203.0.113.41, 203.0.113.66, 192.0.2.10 |
| 20 | 0.5 | 1 | 0 | 203.0.113.15 |
| 20 | 0.9 | 1 | 0 | 203.0.113.15 |
| 20 | none | 1 | 0 | 203.0.113.15 |

Without a failure-rate condition the campus Wi-Fi gateway fires; the 90% condition removes it without losing any spraying address at 10 accounts.

## What the rules cannot see

- Low-and-slow guessing below the thresholds, and guessing spread over many unrelated address ranges.
- An attacker on a residential, mobile or campus address (UA-1 depends on `ip-context.csv`).
- A success from a different address than the failures (SA-1); the warm-up sample shows exactly this case (`stu-311`).
- Mobile and SSO have no per-address limit, and mobile reasons cannot separate unknown accounts from wrong passwords.
