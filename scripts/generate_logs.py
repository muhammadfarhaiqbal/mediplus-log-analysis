#!/usr/bin/env python3
"""Generate entirely fictional sample logs for the MediPlus pharmacy chain.

No real people, systems, or addresses are represented. IP addresses use
documentation/private ranges and all usernames are invented.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs"
LOGS.mkdir(exist_ok=True)
START = datetime(2026, 12, 12, 8, 0, 0)

staff = ["a.khan", "s.ahmed", "m.ali", "f.noor", "h.rahman"]
staff_ips = ["192.168.10.21", "192.168.10.22", "192.168.10.23", "192.168.10.24"]
pages = ["/", "/medicines", "/medicines/paracetamol", "/branches", "/about", "/contact", "/offers", "/cart"]

# ---------------- Linux auth.log ----------------
auth = []
t = START
for i in range(55):
    t += timedelta(minutes=random.randint(2, 9))
    user, ip = random.choice(staff), random.choice(staff_ips)
    stamp = t.strftime("%b %d %H:%M:%S")
    if i % 11 == 5:  # occasional normal typo
        auth.append(f"{stamp} mediplus-server sshd[{4200+i}]: Failed password for {user} from {ip} port {random.randint(40000,60000)} ssh2")
    auth.append(f"{stamp} mediplus-server sshd[{4200+i}]: Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2")

# Planted pattern 1: SSH brute force from one external documentation IP
attack_t = START + timedelta(hours=5, minutes=12)
for i in range(24):
    bt = attack_t + timedelta(seconds=i * 18)
    user = random.choice(["admin", "root", "ubuntu", "a.khan", "test"])
    auth.append(f"{bt.strftime('%b %d %H:%M:%S')} mediplus-server sshd[{5100+i}]: Failed password for {user} from 203.0.113.77 port {random.randint(30000,60000)} ssh2")
auth.sort(key=lambda line: line[:15])

# ---------------- Web access.log ----------------
access = []
t = START
for i in range(120):
    t += timedelta(minutes=random.randint(1, 6))
    ip, page = random.choice(staff_ips + ["198.51.100.15", "198.51.100.16"]), random.choice(pages)
    status = 200 if i % 17 else 304
    access.append(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0500] "GET {page} HTTP/1.1" {status} {random.randint(800,9000)} "-" "Mozilla/5.0"')

# Planted pattern 2: web scanning / 404 burst
scan_paths = ["/wp-admin", "/wp-login.php", "/.env", "/phpmyadmin", "/admin", "/backup.zip", "/config.php", "/.git/config"]
scan_t = START + timedelta(hours=7, minutes=3)
for i, path in enumerate(scan_paths * 3):
    st = scan_t + timedelta(seconds=i * 11)
    access.append(f'203.0.113.99 - - [{st.strftime("%d/%b/%Y:%H:%M:%S")} +0500] "GET {path} HTTP/1.1" 404 153 "-" "python-requests/2.32"')
access.sort(key=lambda line: datetime.strptime(line.split("[")[1].split(" ")[0], "%d/%b/%Y:%H:%M:%S"))

# ---------------- Windows events CSV ----------------
rows = []
t = START
for i in range(60):
    t += timedelta(minutes=random.randint(3, 12))
    rows.append({
        "TimeCreated": t.strftime("%Y-%m-%d %H:%M:%S"), "EventID": 4624,
        "AccountName": random.choice(staff), "LogonType": random.choice([2, 2, 3, 7]),
        "SourceIP": random.choice(staff_ips), "Workstation": f"MEDIPLUS-PC{random.randint(1,8):02d}",
        "Status": "Success",
    })

# Planted pattern 3: unusual night-time remote logons + failures for one account
night = START + timedelta(hours=15, minutes=20)  # 23:20
for i in range(8):
    nt = night + timedelta(minutes=i * 2)
    rows.append({
        "TimeCreated": nt.strftime("%Y-%m-%d %H:%M:%S"), "EventID": 4625,
        "AccountName": "f.noor", "LogonType": 10, "SourceIP": "203.0.113.55",
        "Workstation": "UNKNOWN-PC", "Status": "Failure",
    })
rows.append({
    "TimeCreated": (night + timedelta(minutes=18)).strftime("%Y-%m-%d %H:%M:%S"),
    "EventID": 4624, "AccountName": "f.noor", "LogonType": 10,
    "SourceIP": "203.0.113.55", "Workstation": "UNKNOWN-PC", "Status": "Success",
})
rows.sort(key=lambda r: r["TimeCreated"])

(LOGS / "auth.log").write_text("\n".join(auth) + "\n")
(LOGS / "access.log").write_text("\n".join(access) + "\n")
with open(LOGS / "windows_events.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)

print(f"Wrote {len(auth)} auth lines, {len(access)} access lines, {len(rows)} Windows events")
