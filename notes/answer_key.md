# Answer Key — Planted Attack Patterns

All data is generated sample data. The generator
(`scripts/generate_logs.py`) deliberately planted these patterns:

1. **SSH brute force** — 24 failed SSH logins from `203.0.113.77`
   starting `Dec 12 13:12:00`, trying usernames `admin`, `root`, `ubuntu`,
   `a.khan`, `test` in `logs/auth.log`.

2. **Web scanning / 404 burst** — 24 requests from `203.0.113.99`
   starting `12/Dec/2026:15:03:00` for `/wp-admin`, `/wp-login.php`,
   `/.env`, `/phpmyadmin`, `/admin`, `/backup.zip`, `/config.php`,
   `/.git/config` (repeated 3 times), all HTTP 404, user-agent
   `python-requests/2.32`, in `logs/access.log`.

3. **Unusual Windows remote logon** — 8 failed logons (EventID 4625)
   then 1 success (EventID 4624) for `f.noor`, LogonType 10, from
   `203.0.113.55` / `UNKNOWN-PC`, `2026-12-12 23:20`–`23:38`, in
   `logs/windows_events.csv`.

The baseline note (`notes/baseline.md`) identifies all three planted
patterns with exact quoted log lines.
