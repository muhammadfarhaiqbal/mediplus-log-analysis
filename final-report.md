# MediPlus SOC Starter — Final Report

Ezitech Cyber Security Internship (SOC Analyst, Blue Team)
Muhammad Farhan Iqbal (Intern ID: ETI-40984) · 18 December 2026

> All logs, hosts and users in this project are generated sample data
> created by me for the fictional MediPlus pharmacy chain. Nothing
> touches a real system, staff member or customer.

## 1. What was built

A small, honest first detection capability for a pharmacy chain with
no SOC and no SIEM, using only sample data:

- **Task 1** — A Python generator (`scripts/generate_logs.py`) creates
  three sample logs (Linux `auth.log`, web `access.log`, Windows event
  CSV) with normal staff activity and three planted attack patterns.
  Manual `grep`/`awk` analysis produced a baseline note
  (`notes/baseline.md`) separating normal from suspicious behaviour
  with exact log lines as evidence. Task 1 was approved 100/100.
- **Task 2** — Four Sigma rules (`rules/`) turn the baseline into
  detections, with a Python test harness
  (`scripts/test_sigma_rules.py`) that scores true positives, false
  positives and missed events against the answer key. One tuning pass
  cut the SSH rule's false-positive rate from 17.2% to 0%.
- **Task 3** — An incident playbook for the top alert
  (`notes/playbook.md`), rehearsed once on the sample data with a
  written timeline, plus this report and a short demo.

## 2. Findings

Normal MediPlus activity is internal (`192.168.10.x`), daytime and
successful. Three patterns break that baseline:

1. **SSH brute force** — 24 failed logins in about 7 minutes from
   `203.0.113.77`, trying `admin`, `root`, `test` and others.
2. **Web scanning** — 24 HTTP 404 requests from `203.0.113.99` for
   sensitive paths (`/.env`, `/wp-admin`, `/.git/config`) with a
   script user-agent.
3. **Off-hours remote logon success** — 8 failed then 1 successful
   Windows LogonType 10 logon for `f.noor` from `203.0.113.55` /
   `UNKNOWN-PC` at 23:20–23:38. This is the top alert because it is
   the only pattern that actually got in.

## 3. Detection results

After tuning, all four rules detect every planted event with no false
positives and nothing missed (66/66 planted events):

```
Rule                               TP   FP  Missed  Planted  FP rate
--------------------------------------------------------------------
ssh_brute_force.yml                24    0       0       24    0.0%
web_scanning.yml                   24    0       0       24     0.0%
unusual_windows_logon.yml           9    0       0        9     0.0%
off_hours_remote_logon.yml          9    0       0        9     0.0%
```

Before tuning, the SSH rule alerted on every failed password,
including 5 normal staff typos (FP rate 17.2%). Adding a correlation
threshold (5+ failures from one source IP within 10 minutes) removed
all 5 false positives without losing any true positive.

## 4. MITRE ATT&CK mapping

| Pattern | Rule | ATT&CK technique |
|---|---|---|
| SSH brute force | `ssh_brute_force.yml` | T1110 Brute Force |
| Web scanning / 404 burst | `web_scanning.yml` | T1595 Active Scanning, T1190 Exploit Public-Facing Application |
| External Windows logon | `unusual_windows_logon.yml` | T1078 Valid Accounts |
| Off-hours RDP logon | `off_hours_remote_logon.yml` | T1078 Valid Accounts, T1021.001 Remote Desktop Protocol |

## 5. Playbook rehearsal

The playbook for the top alert (off-hours remote logon success) was
rehearsed against the sample timeline: detection at the failed-logon
burst, severity raised at the 23:38 success, then simulated
containment (disable account, block IP), cross-log investigation
(the three attacker IPs are separate sources), password reset with
MFA, and a 7-day watch. The rehearsal found one improvement: alert
at the 5th failure to gain about 8 minutes before a success.

## 6. Recommendations for MediPlus

1. MFA on all remote access; RDP only through VPN, never exposed.
2. Alert on 5+ failed logons per account/IP in 10 minutes.
3. Centralise the three log sources so one search covers all of them.
4. Keep this baseline-and-rules cycle monthly as new patterns appear.

## 7. Demo

A 2–3 minute demo script is in `notes/demo-script.md`, ready to record.
It walks through generating the logs, the baseline findings, the Sigma
test harness results before/after tuning, and the playbook timeline.
The recording link will be added to the README once recorded.
