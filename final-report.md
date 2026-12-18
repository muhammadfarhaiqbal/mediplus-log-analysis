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

### Scope, data and method

The scope was deliberately small and reproducible. With no SOC or
SIEM, the project answers a practical starter question: using only
three common log sources, can we describe normal behaviour, spot the
events that do not belong, turn them into testable detections, and
rehearse what an analyst should do when the most serious alert fires?
The sources cover server access, public web exposure, and remote
workstation access.

All data was generated locally with a fixed random seed, so anyone can
regenerate the same logs and check the numbers below. External
addresses use the documentation range `203.0.113.0/24`, internal ones
use `192.168.10.x`, and every person and host is fictional. The method
was manual first, automated second: I counted events by source
address, HTTP status and Windows logon type, recorded exact example
lines in the baseline note, and only then encoded the suspicious
patterns as Sigma rules. That order matters: rules written before understanding normal
activity alert on staff mistakes and become ignored noise.

## 2. Findings

Normal MediPlus activity is internal (`192.168.10.x`), daytime and
successful: 55 successful SSH logins in work hours with only five
isolated failed passwords (typing mistakes), 112 successful web
requests for real pharmacy pages plus normal HTTP 304 cache responses,
and daytime Windows interactive (LogonType 2), unlock (7) and network
(3) logons on named MediPlus PCs. Three patterns break that baseline
in source, timing and behaviour at once:

1. **SSH brute force** — 24 failed logins in about 7 minutes from
   `203.0.113.77`, trying `admin`, `root`, `test` and other generic
   names rather than a real staff account.
2. **Web scanning** — 24 HTTP 404 requests from `203.0.113.99` for
   sensitive paths (`/.env`, `/wp-admin`, `/.git/config`) with a
   script user-agent. Such paths are probed because exposed
   configuration files or admin panels can leak credentials.
3. **Off-hours remote logon success** — 8 failed then 1 successful
   Windows LogonType 10 logon for `f.noor` from `203.0.113.55` /
   `UNKNOWN-PC` at 23:20–23:38. This is the top alert because it is
   the only pattern that actually got in; in a real environment it
   would be treated as a possible account compromise until the owner
   confirmed it. The three external addresses differ, so the logs do
   not prove one coordinated attacker — they are treated as separate
   incidents until evidence links them.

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

Measuring false positives changed the design. The first SSH rule
matched every `Failed password` line, so it caught all 24 attack
events but also five normal staff typos (17.2% false positives). In a
real SOC that creates alert fatigue, and a genuine burst can be missed
in the noise. The tuning added context instead of deleting the rule:
it now requires five or more failures from the same source IP within
10 minutes (`count() by SourceIP >= 5`). A typo or two no longer pages
anyone, while a brute-force burst still crosses the threshold quickly.

Those perfect numbers need an honest limitation. This is a small
generated dataset with a known answer key, not production telemetry.
Real logs contain shared NAT addresses, service accounts, slow attacks
designed to stay under thresholds, and staff who genuinely work at
night. Five failures in ten minutes is a starting threshold to review
against weeks of real data, not a universal truth. The value of the
project is the repeatable cycle — baseline, rule, test, tune,
document — which can be applied again as better data arrives.

## 4. MITRE ATT&CK mapping

| Pattern | Rule | ATT&CK technique |
|---|---|---|
| SSH brute force | `ssh_brute_force.yml` | T1110 Brute Force |
| Web scanning / 404 burst | `web_scanning.yml` | T1595 Active Scanning, T1190 Exploit Public-Facing Application |
| External Windows logon | `unusual_windows_logon.yml` | T1078 Valid Accounts |
| Off-hours RDP logon | `off_hours_remote_logon.yml` | T1078 Valid Accounts, T1021.001 Remote Desktop Protocol |

The mapping gives the findings a shared language and also shows the
gaps: persistence, privilege escalation, defence evasion and
exfiltration would need richer endpoint and network telemetry than
these three logs provide. Naming that gap stops a small detection set
from being mistaken for complete coverage.

## 5. Playbook rehearsal

The playbook for the top alert was rehearsed against the sample
timeline: detection at the failed-logon burst, severity raised at the
23:38 success, then simulated containment (disable account, block
IP), cross-log investigation (the three attacker IPs are separate
sources), password reset with MFA, and a 7-day watch. In practice the
playbook separates speed from certainty: triage confirms account,
source, workstation and time in the raw log and checks with the owner
through a known channel — never by replying inside the suspicious
session. If the logon was not expected, containment comes before a
long investigation, and recovery includes watching the account and
confirming normal daytime logons resume. The rehearsal found one
improvement: alert at the 5th failure to gain about 8 minutes before
a success, instead of alerting only once the attacker is already in.

## 6. Recommendations for MediPlus

1. MFA on all remote access; RDP only through VPN, never exposed.
   This comes first because it directly weakens the attack that
   succeeded — a correct password alone should not be enough from an
   unknown external host.
2. Alert on 5+ failed logons per account/IP in 10 minutes, to buy
   response time before compromise.
3. Centralise the three log sources with synchronised clocks, so one
   search covers all of them during investigation.
4. Keep this baseline-and-rules cycle monthly, reviewing false
   positives openly, and maintain an asset/account list so analysts
   know which workstations and users are expected.

## 7. Demo

A 2–3 minute demo script is in `notes/demo-script.md`. It walks
through generating the logs, the baseline findings, the Sigma test
harness results before/after tuning, and the playbook timeline. A
recorded terminal demo (`demo.cast`, linked in the README; play with
`asciinema play demo.cast`) shows the test harness running with the
results above.

## 8. Conclusion

This project built a small but complete blue-team loop: generate safe
sample data, establish a baseline, identify three suspicious
patterns, encode four Sigma detections, measure and tune them, map
them to MITRE ATT&CK, and rehearse a response to the one pattern that
achieved a successful logon. The strongest result is not the perfect
score on planted data; it is the documented reasoning another analyst
can rerun, challenge and improve. For MediPlus, the immediate
priorities are MFA, restricted remote access and earlier alerting on
repeated failures. With centralised logs and regular tuning, these
starter detections could grow into a practical monitoring capability
without pretending three log files alone provide complete security.
