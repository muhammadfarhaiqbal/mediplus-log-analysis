# MediPlus Sample Log Analysis

Ezitech Cyber Security Internship — Task 1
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
