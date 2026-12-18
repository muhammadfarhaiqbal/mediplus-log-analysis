# Incident Playbook — Off-Hours Remote Logon Success (Top Alert)

Ezitech Cyber Security Internship — Task 3
Muhammad Farhan Iqbal (Intern ID: ETI-40984)

> All data is generated sample data for the fictional MediPlus pharmacy
> chain. This playbook was rehearsed on the sample logs in this repo only.

## Why this is the top alert

Of the three planted patterns, only this one ends in a **successful**
logon: 8 failed Windows remote logons (EventID 4625, LogonType 10) for
account `f.noor` from external IP `203.0.113.55` / `UNKNOWN-PC` between
23:20 and 23:34 on 12 Dec 2026, then a success (EventID 4624) at 23:38.
The SSH brute force and web scanning never got in; this one did, so it
is handled first. Detected by `rules/off_hours_remote_logon.yml` and
`rules/unusual_windows_logon.yml` (MITRE ATT&CK T1078 Valid Accounts,
T1021.001 Remote Desktop Protocol, T1110 Brute Force).

## Trigger

Any of: LogonType 10 logon outside 08:00–20:00, a logon from a
non-`192.168.10.x` source, or 5+ failed logons for one account in
10 minutes followed by a success.

## Steps

1. **Triage (5 min)** — Confirm the alert in the raw log: account,
   source IP, workstation, time, success/failure. Check whether the
   user was expected to work remotely that night (ask the user/manager
   on a known channel, never reply to the suspicious session).
2. **Contain (10 min)** — If not expected: disable the account
   temporarily, block the source IP at the firewall, and disconnect
   the remote session. Do not delete logs.
3. **Investigate (30 min)** — Search all three logs for the same IP,
   account and workstation. In the sample data `203.0.113.55` appears
   only in these 9 Windows events; the SSH (`203.0.113.77`) and web
   (`203.0.113.99`) attackers are separate sources, so treat them as
   separate incidents until evidence links them.
4. **Eradicate** — Force a password reset for the account, enable MFA
   for remote access, remove any new accounts/tasks created in the
   session window, and patch/close RDP exposure (VPN-only access).
5. **Recover** — Re-enable the account with the new password + MFA,
   watch it closely for 7 days, and confirm normal daytime logons
   resume from known workstations.
6. **Lessons learned** — Record timeline, what detection caught it,
   and one improvement (here: alert on the 5th failure, before the
   success, not only on the success).

## Rehearsal timeline (sample data, 12 Dec 2026)

| Time (PKT) | Event | Playbook action |
|---|---|---|
| 23:20–23:34 | 8 failed LogonType 10 logons, `f.noor`, `203.0.113.55` | Rule fires on off-hours/external pattern; triage starts |
| 23:38 | Successful logon, same source | Severity raised to top alert; containment decision |
| +5 min | Account owner check (simulated: not expected) | Contain: disable account, block IP |
| +15 min | Cross-log search for IP/account | No matches in auth.log/access.log; separate incidents |
| +45 min | Password reset + MFA enforced (simulated) | Eradicate and recover |
| Next day | Report written, 7-day watch started | Lessons learned recorded |

Rehearsal result: the detection fired on all 9 planted events with
0 false positives (see README Task 2 results). The one gap found is
timing — alerting at the 5th failure would give roughly 8 extra
minutes before the successful logon.
