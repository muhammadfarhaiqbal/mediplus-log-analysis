# Baseline Note — Normal vs Suspicious Activity

All logs are generated sample data for the fictional MediPlus pharmacy
chain. I inspected the three log files manually and used `grep`/`awk`
to count patterns before writing this note.

## Normal patterns

1. **Staff SSH logins succeed from internal IPs during work hours**
   (55 successful logins, all from `192.168.10.x`):
   > `Dec 12 08:03:00 mediplus-server sshd[4200]: Accepted password for a.khan from 192.168.10.23 port 48024 ssh2`

2. **An occasional single failed SSH login (typo), followed by normal work**
   — only 5 such failures, spread across internal IPs:
   > `Dec 12 08:23:00 mediplus-server sshd[4205]: Failed password for s.ahmed from 192.168.10.24 port 59309 ssh2`

3. **Normal web browsing returns HTTP 200 on real pharmacy pages**
   (112 requests):
   > `192.168.10.21 - - [12/Dec/2026:08:06:00 +0500] "GET /branches HTTP/1.1" 200 1451 "-" "Mozilla/5.0"`

4. **Cached pages return HTTP 304** — normal browser behaviour:
   > `192.168.10.21 - - [12/Dec/2026:08:02:00 +0500] "GET /medicines HTTP/1.1" 304 4653 "-" "Mozilla/5.0"`

5. **Windows interactive logons (LogonType 2) on known workstations**
   during the day:
   > `2026-12-12 08:07:00,4624,a.khan,2,192.168.10.23,MEDIPLUS-PC03,Success`

6. **Windows unlock logons (LogonType 7)** when staff return to their PC:
   > `2026-12-12 09:17:00,4624,m.ali,7,192.168.10.23,MEDIPLUS-PC01,Success`

## Suspicious patterns

1. **SSH brute force** — 24 failed logins in about 7 minutes from one
   external IP, trying usernames like `admin`, `root`, `test`:
   > `Dec 12 13:12:00 mediplus-server sshd[5100]: Failed password for admin from 203.0.113.77 port 31657 ssh2`
   > `Dec 12 13:12:18 mediplus-server sshd[5101]: Failed password for test from 203.0.113.77 port 57394 ssh2`

2. **Web scanning / HTTP 404 burst** — 24 requests for sensitive paths
   (`/wp-admin`, `/.env`, `/phpmyadmin`, `/.git/config`) from one IP using
   a script user-agent, all returning 404:
   > `203.0.113.99 - - [12/Dec/2026:15:03:00 +0500] "GET /wp-admin HTTP/1.1" 404 153 "-" "python-requests/2.32"`
   > `203.0.113.99 - - [12/Dec/2026:15:03:11 +0500] "GET /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.32"`

3. **Unusual night-time remote Windows logons** — 8 failures then a success
   for one account at 23:20–23:38, LogonType 10 (RemoteInteractive) from an
   external IP and unknown workstation:
   > `2026-12-12 23:20:00,4625,f.noor,10,203.0.113.55,UNKNOWN-PC,Failure`
   > `2026-12-12 23:38:00,4624,f.noor,10,203.0.113.55,UNKNOWN-PC,Success`

## Commands used and real output

### Failed SSH logins by IP

```bash
grep "Failed password" logs/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr
```

```
     24 203.0.113.77
      2 192.168.10.24
      2 192.168.10.22
      1 192.168.10.23
```

One external IP produced 24 of the 29 failures — a clear brute-force burst
compared with 1–2 typo failures per internal IP.

### HTTP 404 bursts by IP

```bash
awk '$9==404 {print $1}' logs/access.log | sort | uniq -c | sort -nr
```

```
     24 203.0.113.99
```

All 404s came from a single IP in a short burst — scanning, not browsing.

### Windows logon types

```bash
awk -F, 'NR>1 {print $4}' logs/windows_events.csv | sort | uniq -c | sort -nr
```

```
     29 2
     16 7
     15 3
      9 10
```

LogonType 2 (interactive), 7 (unlock) and 3 (network) are the normal
daytime pattern. All 9 LogonType 10 (RemoteInteractive) events belong to
the night-time incident above, which makes them stand out.

## Conclusion

The baseline is internal, daytime, successful activity. The three
suspicious patterns break that baseline in source (external IP), timing
(burst / night), and behaviour (many failures, sensitive paths, unknown
workstation), so they are the first events I would investigate and alert on.
