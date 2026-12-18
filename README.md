# MediPlus Sample Log Analysis

Ezitech Cyber Security Internship — Tasks 1–3
Muhammad Farhan Iqbal (Intern ID: ETI-40984)

> **All data in this repository is generated sample data.** MediPlus is a
> fictional pharmacy chain. No real people, systems, accounts, or networks
> are represented. IP addresses use private/documentation ranges.

## What this project does

A short Python generator creates three realistic sample log files for the
fictional MediPlus pharmacy chain, with known attack patterns planted inside
normal activity. I then inspected the logs manually with `grep` and `awk`
to separate normal behaviour from suspicious events.

## Structure

```
logs/
  auth.log            Linux SSH log (failed + successful logins)
  access.log          Web server access log (normal browsing + scanning)
  windows_events.csv  Windows logon events export
scripts/
  generate_logs.py    Python generator for all three log files
notes/
  baseline.md         Normal vs suspicious patterns, commands and counts
  answer_key.md       Planted attack patterns (answer key)
```

## How to run

```bash
python3 scripts/generate_logs.py
```

This regenerates the three files in `logs/` (fixed random seed, so the
output is reproducible).

## Findings summary

Normal activity is staff logging in from internal `192.168.10.x` addresses
during working hours and browsing normal pharmacy pages. Against that
baseline, three suspicious patterns stand out: an SSH brute-force burst,
a web scanning / HTTP 404 burst, and unusual night-time remote Windows
logons. Full detail, exact log lines, and command output are in
`notes/baseline.md`.

## Task 2 — Sigma rules and false-positive measurement

Four Sigma rules in `rules/` turn the Task 1 baseline findings into
detections:

```
rules/
  ssh_brute_force.yml          Repeated failed SSH logins (T1110)
  web_scanning.yml             HTTP 404 burst on sensitive paths (T1595/T1190)
  unusual_windows_logon.yml    Windows logon from external IP (T1078)
  off_hours_remote_logon.yml   Off-hours RDP logon, LogonType 10 (T1078/T1021.001)
scripts/
  test_sigma_rules.py          Runs the rules against logs/ and scores them
```

Run the test harness:

```bash
python3 scripts/test_sigma_rules.py
```

It compares alerts against the planted patterns in `notes/answer_key.md`
and reports true positives (TP), false positives (FP) and missed events.

### Results before tuning

```
Rule                               TP   FP  Missed  Planted  FP rate
--------------------------------------------------------------------
ssh_brute_force.yml                24    5       0       24    17.2%
web_scanning.yml                   24    0       0       24     0.0%
unusual_windows_logon.yml           9    0       0        9     0.0%
off_hours_remote_logon.yml          9    0       0        9     0.0%
```

The SSH rule was the noisiest: it alerted on every single failed
password, including 5 normal staff typos from internal addresses
(FP rate 17.2%).

### Tuning the SSH rule

Changed lines in `rules/ssh_brute_force.yml` — added a correlation
threshold so the rule only fires on 5 or more failures from the same
source IP within 10 minutes:

```diff
 detection:
     selection:
         Message|contains: 'Failed password'
-    condition: selection
+    timeframe: 10m
+    condition: selection | count() by SourceIP >= 5
```

### Results after tuning

```
Rule                               TP   FP  Missed  Planted  FP rate
--------------------------------------------------------------------
ssh_brute_force.yml                24    0       0       24     0.0%
web_scanning.yml                   24    0       0       24     0.0%
unusual_windows_logon.yml           9    0       0        9     0.0%
off_hours_remote_logon.yml          9    0       0        9     0.0%
```

SSH false positives dropped from 5 to 0 (FP rate 17.2% -> 0.0%) with
no true positives lost and nothing missed: all 66 planted attack
events are still detected across the four rules.


## Task 3 — Top-alert playbook, rehearsal and final report

The top alert is the successful off-hours remote Windows logon
(`f.noor`, 23:38, external IP) — the only planted pattern that got in.

```
notes/playbook.md       Incident playbook + rehearsal timeline (MITRE T1078/T1021.001/T1110)
final-report.md         2–3 page final report with MITRE ATT&CK mapping
notes/demo-script.md    2–3 minute demo recording script
demo.cast               Recorded terminal demo (asciinema cast): log
                        generation, baseline, Sigma results, playbook
                        Play: asciinema play demo.cast
```

Rehearsal result: detection fired on all 9 planted off-hours logon
events with 0 false positives. Improvement found: alert at the 5th
failed logon to gain ~8 minutes before a successful logon.
