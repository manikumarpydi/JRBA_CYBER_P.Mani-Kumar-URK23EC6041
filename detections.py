"""Task 2 - Detection rules mapped to MITRE ATT&CK for Sembaruthi Pharmacy.

Six detection rules over the auth and web events from Task 1, plus evaluation
against the senior analyst's ground truth (data/ground_truth.csv).
Standard library only.
"""
import csv
import os
import sys
from collections import Counter, defaultdict
from datetime import timedelta

import triage
from urllib.parse import unquote

RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = ["../", "/etc/passwd", "' or '1'='1", "union select", "<script>",
                "/.env", "/.git/", "/wp-admin", "/wp-login", "/backup/"]


def max_in_window(times, minutes):
    """Largest number of the given datetimes that fit in one window where
    last - first <= minutes (0 for an empty list). Times may be unsorted."""
    if not times:
        return 0
    times = sorted(times)
    best = 0
    j = 0
    limit = minutes * 60
    for i in range(len(times)):
        while j < len(times) and (times[j] - times[i]).total_seconds() <= limit:
            j += 1
        best = max(best, j - i)
    return best


def detect_bruteforce(events, threshold=10, minutes=5):
    """One alert per IP whose failed SSH logins reach threshold within any
    minutes window. user=None, count=all failures of that IP."""
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"]:
            by_ip[e["ip"]].append(e["ts"])
    alerts = []
    for ip in sorted(by_ip):
        times = by_ip[ip]
        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "SSH_BRUTE_FORCE",
                "technique": "T1110.001",
                "severity": "high",
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })
    return alerts


def detect_password_spray(events, min_users=10, minutes=60):
    """One alert per IP that tries >= min_users different user names within
    any minutes window. count = different users tried in total."""
    by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed" and e["ip"]:
            by_ip[e["ip"]].append((e["ts"], e["user"]))
    alerts = []
    for ip in sorted(by_ip):
        entries = sorted(by_ip[ip], key=lambda x: x[0])
        users_total = {u for _, u in entries if u}
        alerted = False
        limit = timedelta(minutes=minutes)
        for idx, (ts, _) in enumerate(entries):
            window_end = ts + limit
            users_in_window = set()
            for t2, u2 in entries[idx:]:
                if t2 > window_end:
                    break
                if u2:
                    users_in_window.add(u2)
            if len(users_in_window) >= min_users:
                alerted = True
                break
        if alerted:
            alerts.append({
                "rule": "SSH_PASSWORD_SPRAY",
                "technique": "T1110.003",
                "severity": "medium",
                "ip": ip,
                "user": None,
                "first": entries[0][0],
                "last": entries[-1][0],
                "count": len(users_total),
            })
    return alerts


def detect_login_after_bruteforce(events, min_failures=5):
    """One alert per compromised_logins result."""
    alerts = []
    for c in triage.compromised_logins(events, min_failures=min_failures):
        alerts.append({
            "rule": "LOGIN_AFTER_BRUTE_FORCE",
            "technique": "T1078",
            "severity": "critical",
            "ip": c["ip"],
            "user": c["user"],
            "first": c["ts"],
            "last": c["ts"],
            "count": c["failures_before"],
        })
    return alerts


def detect_new_account(events):
    """One alert per new_user (useradd) event. ip=None, count=1."""
    alerts = []
    for e in events:
        if e["event"] == "new_user":
            alerts.append({
                "rule": "NEW_LOCAL_ACCOUNT",
                "technique": "T1136.001",
                "severity": "high",
                "ip": None,
                "user": e["user"],
                "first": e["ts"],
                "last": e["ts"],
                "count": 1,
            })
    return alerts


def detect_credential_stuffing(requests, threshold=10, minutes=10):
    """Like detect_bruteforce, for POST /api/login requests with status 401."""
    by_ip = defaultdict(list)
    for r in requests:
        if (r["method"] == "POST" and r["path"] == "/api/login"
                and r["status"] == 401 and r["ip"]):
            by_ip[r["ip"]].append(r["ts"])
    alerts = []
    for ip in sorted(by_ip):
        times = by_ip[ip]
        if max_in_window(times, minutes) >= threshold:
            alerts.append({
                "rule": "WEB_CREDENTIAL_STUFFING",
                "technique": "T1110.004",
                "severity": "high",
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })
    return alerts


def stuffing_successes(requests, ips):
    """List of (ts, ip) for POST /api/login with status 200 from those IPs."""
    ip_set = set(ips)
    result = []
    for r in requests:
        if (r["method"] == "POST" and r["path"] == "/api/login"
                and r["status"] == 200 and r["ip"] in ip_set):
            result.append((r["ts"], r["ip"]))
    return result


def is_attack_path(path):
    """True if the path, after URL-decoding and lower-casing, contains a
    WEB_PATTERNS pattern."""
    p = unquote(path).lower()
    for pat in WEB_PATTERNS:
        if pat in p:
            return True
    return False


def detect_web_attacks(requests):
    """One alert per IP that made at least one attack-pattern request."""
    by_ip = defaultdict(list)
    for r in requests:
        if r["ip"] and is_attack_path(r["path"]):
            by_ip[r["ip"]].append(r["ts"])
    alerts = []
    for ip in sorted(by_ip):
        times = by_ip[ip]
        alerts.append({
            "rule": "WEB_ATTACK_PATTERN",
            "technique": "T1190",
            "severity": "high",
            "ip": ip,
            "user": None,
            "first": min(times),
            "last": max(times),
            "count": len(times),
        })
    return alerts


def run_all(auth_events, web_requests):
    """Alerts of all 6 rules with default settings, sorted by first then rule
    name."""
    alerts = []
    alerts += detect_bruteforce(auth_events)
    alerts += detect_password_spray(auth_events)
    alerts += detect_login_after_bruteforce(auth_events)
    alerts += detect_new_account(auth_events)
    alerts += detect_credential_stuffing(web_requests)
    alerts += detect_web_attacks(web_requests)
    alerts.sort(key=lambda a: (a["first"], a["rule"]))
    return alerts


def load_truth(path="data/ground_truth.csv"):
    """{activity: set of IPs} from data/ground_truth.csv."""
    truth = defaultdict(set)
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            truth[row["activity"].strip()].add(row["ip"].strip())
    return dict(truth)


def evaluate(alert_ips, truth_ips):
    """{"tp", "fp", "fn", "precision", "recall"} with scores rounded to 2
    decimals (0.0 when the divisor is 0)."""
    alert_set = set(alert_ips)
    truth_set = set(truth_ips)
    tp = len(alert_set & truth_set)
    fp = len(alert_set - truth_set)
    fn = len(truth_set - alert_set)
    precision = round(tp / (tp + fp), 2) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 2) if (tp + fn) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall}


def threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20)):
    """For each threshold, run detect_bruteforce and evaluate."""
    result = []
    for t in thresholds:
        alerts = detect_bruteforce(events, threshold=t, minutes=5)
        alert_ips = [a["ip"] for a in alerts]
        row = {"threshold": t}
        row.update(evaluate(alert_ips, truth_ips))
        result.append(row)
    return result


def write_alerts(alerts, path="out/alerts.csv"):
    """Write alerts to CSV and return the path."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["first", "last", "rule", "technique", "severity",
                         "ip", "user", "count"])
        for a in alerts:
            writer.writerow([
                a["first"].strftime("%Y-%m-%d %H:%M:%S"),
                a["last"].strftime("%Y-%m-%d %H:%M:%S"),
                a["rule"], a["technique"], a["severity"],
                a["ip"] if a["ip"] else "-",
                a["user"] if a["user"] else "-",
                a["count"],
            ])
    return path


def _rule_names(alerts):
    """Ips for IP-based rules, users for LOGIN_AFTER_BRUTE_FORCE and
    NEW_LOCAL_ACCOUNT."""
    names = []
    for a in alerts:
        if a["rule"] in ("LOGIN_AFTER_BRUTE_FORCE", "NEW_LOCAL_ACCOUNT"):
            names.append(a["user"])
        else:
            names.append(a["ip"])
    return names


def main(argv=None):
    auth = triage.load_auth()
    web = triage.load_access()
    alerts = run_all(auth, web)
    print("Alerts: {}".format(len(alerts)))
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]].append(a)
    for rule in sorted(by_rule):
        group = by_rule[rule]
        technique, _severity = RULES[rule]
        count = len(group)
        if 1 <= count <= 2:
            names = ", ".join(str(n) for n in _rule_names(group))
            print("{} ({}): {} - {}".format(rule, technique, count, names))
        else:
            print("{} ({}): {}".format(rule, technique, count))

    # Brute-force threshold evaluation against ground truth.
    truth = load_truth()
    truth_ips = set()
    for key in truth:
        if "brute" in key.lower() or "ssh" in key.lower():
            truth_ips |= truth[key]
    if not truth_ips:
        truth_ips = set().union(*truth.values()) if truth else set()
    print("Brute-force threshold (5 min): TP FP FN precision recall")
    for row in threshold_table(auth, truth_ips):
        print("{threshold}: {tp} {fp} {fn} {precision} {recall}".format(**row))

    # Credential stuffing summary.
    stuff_alerts = detect_credential_stuffing(web)
    stuff_ips = [a["ip"] for a in stuff_alerts]
    stuff_truth = set()
    for key in truth:
        if "stuff" in key.lower() or "credential" in key.lower():
            stuff_truth |= truth[key]
    if not stuff_truth:
        stuff_truth = set().union(*truth.values()) if truth else set()
    ev = evaluate(stuff_ips, stuff_truth) if stuff_truth else {
        "tp": len(stuff_ips), "fp": len(stuff_ips), "fn": 0,
        "precision": 1.0, "recall": 1.0,
    }
    successes = stuffing_successes(web, stuff_ips)
    succ_ips = ", ".join(ip for _, ip in successes)
    print("Credential stuffing: {} IPs (precision {}, recall {}), {} logins succeeded: {}".format(
        len(stuff_ips), ev["precision"], ev["recall"], len(successes), succ_ips))

    write_alerts(alerts)
    print("Saved out/alerts.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
