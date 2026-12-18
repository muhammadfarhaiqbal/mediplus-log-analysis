# Demo script (2–3 minutes) — record on laptop, link in README

1. (0:00) "I am Muhammad Farhan Iqbal, Ezitech SOC intern. This is my
   MediPlus SOC starter project. All data is generated sample data."
2. (0:20) Run `python3 scripts/generate_logs.py` — show the three log
   files appearing in `logs/`.
3. (0:45) Show `notes/baseline.md` — normal internal daytime activity
   vs the three suspicious patterns, with the exact log lines.
4. (1:15) Open `rules/` — four Sigma rules, each mapped to MITRE
   ATT&CK. Run `python3 scripts/test_sigma_rules.py` — show the table:
   66/66 planted events detected, 0 false positives after tuning
   (SSH rule was 17.2% before tuning).
5. (2:00) Open `notes/playbook.md` — top alert is the successful
   off-hours remote logon at 23:38; walk the rehearsal timeline.
6. (2:40) Close: "Next steps for MediPlus: MFA, VPN-only RDP, and
   alerting at the fifth failed logon. Thank you."
