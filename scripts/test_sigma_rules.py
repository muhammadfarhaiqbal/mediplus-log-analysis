#!/usr/bin/env python3
"""Test the Sigma rules in rules/ against the sample logs in logs/.

Each rule's detection logic is mirrored here in plain Python (no SIEM
needed). Ground truth comes from notes/answer_key.md: the planted
attack patterns are known, so every alert can be labelled true positive
(TP, part of a planted pattern) or false positive (FP, normal activity).
Planted events that a rule does not alert on are counted as missed.

The SSH rule supports an optional correlation threshold read from its
YAML file: if the rule contains "count() by SourceIP >= N", only IPs
with at least N failed logins alert.
"""
import csv
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "logs"
RULES = ROOT / "rules"

# Ground truth from notes/answer_key.md (planted attacker IPs)
ATTACK_IPS = {
    "ssh": "203.0.113.77",      # 24 failed SSH logins
    "web": "203.0.113.99",      # 24 scanning requests, all 404
    "windows": "203.0.113.55",  # 8 failed + 1 successful remote logon
}
SENSITIVE_PATHS = ["/wp-admin", "/wp-login.php", "/.env", "/phpmyadmin",
                   "/admin", "/backup.zip", "/config.php", "/.git/config"]


def ssh_threshold():
    text = (RULES / "ssh_brute_force.yml").read_text()
    m = re.search(r"count\(\) by SourceIP >= (\d+)", text)
    return int(m.group(1)) if m else 1


def test_ssh():
    lines = (LOGS / "auth.log").read_text().splitlines()
    failed = []
    for line in lines:
        m = re.search(r"Failed password for \S+ from (\S+)", line)
        if m:
            failed.append(m.group(1))
    threshold = ssh_threshold()
    counts = Counter(failed)
    alert_ips = {ip for ip, n in counts.items() if n >= threshold}
    alerts = [ip for ip in failed if ip in alert_ips]
    tp = sum(1 for ip in alerts if ip == ATTACK_IPS["ssh"])
    fp = len(alerts) - tp
    planted = counts[ATTACK_IPS["ssh"]]
    return tp, fp, planted - tp, planted


def test_web():
    tp = fp = planted = 0
    for line in (LOGS / "access.log").read_text().splitlines():
        m = re.match(r'(\S+) .*"\w+ (\S+) HTTP/[\d.]+" (\d+)', line)
        if not m:
            continue
        ip, path, status = m.group(1), m.group(2), int(m.group(3))
        if ip == ATTACK_IPS["web"]:
            planted += 1
        if status == 404 and any(p in path for p in SENSITIVE_PATHS):
            if ip == ATTACK_IPS["web"]:
                tp += 1
            else:
                fp += 1
    return tp, fp, planted - tp, planted


def windows_rows():
    with open(LOGS / "windows_events.csv") as f:
        return list(csv.DictReader(f))


def test_unusual_windows():
    tp = fp = planted = 0
    for row in windows_rows():
        if row["SourceIP"] == ATTACK_IPS["windows"]:
            planted += 1
        if int(row["EventID"]) in (4624, 4625) and \
                not row["SourceIP"].startswith("192.168.10."):
            if row["SourceIP"] == ATTACK_IPS["windows"]:
                tp += 1
            else:
                fp += 1
    return tp, fp, planted - tp, planted


def test_off_hours():
    tp = fp = planted = 0
    for row in windows_rows():
        if row["SourceIP"] == ATTACK_IPS["windows"]:
            planted += 1
        hour = int(row["TimeCreated"][11:13])
        if int(row["EventID"]) in (4624, 4625) and \
                int(row["LogonType"]) == 10 and (hour < 7 or hour >= 20):
            if row["SourceIP"] == ATTACK_IPS["windows"]:
                tp += 1
            else:
                fp += 1
    return tp, fp, planted - tp, planted


def main():
    tests = [
        ("ssh_brute_force.yml", test_ssh),
        ("web_scanning.yml", test_web),
        ("unusual_windows_logon.yml", test_unusual_windows),
        ("off_hours_remote_logon.yml", test_off_hours),
    ]
    print(f"{'Rule':<32} {'TP':>4} {'FP':>4} {'Missed':>7} {'Planted':>8} {'FP rate':>8}")
    print("-" * 68)
    for name, fn in tests:
        tp, fp, missed, planted = fn()
        alerts = tp + fp
        rate = f"{fp / alerts:.1%}" if alerts else "n/a"
        print(f"{name:<32} {tp:>4} {fp:>4} {missed:>7} {planted:>8} {rate:>8}")


if __name__ == "__main__":
    main()
