"""Task 1 - Log analysis and incident triage for Sembaruthi Pharmacy.

Parses data/auth.log (OpenSSH/syslog) and data/access.log (nginx combined),
summarises the events, finds the break-in and builds an incident timeline
for the attacker IPs. Standard library only.
"""
import csv
import ipaddress
import os
import re
import sys
from collections import Counter

import sec_utils

AUTH_LOG = "data/auth.log"
ACCESS_LOG = "data/access.log"
TIMELINE_PATH = "out/timeline.csv"

OFFICE_NET = ipaddress.ip_network("10.20.0.0/16")

AUTH_LINE_RE = re.compile(
    r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) (\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
)
ACCESS_LINE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
)


def _extract_ip(message):
    m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", message)
    return m.group(1) if m else None


def _extract_port(message):
    m = re.search(r"port (\d+)", message)
    return int(m.group(1)) if m else None


def parse_auth_line(line, year=2026):
    """Parse one syslog auth line into a dict, or None for unrelated lines.

    Keys: ts, host, process, event, user, ip, port (int), method,
    invalid_user (bool), command.
    """
    line = line.rstrip("\r\n")
    m = AUTH_LINE_RE.match(line)
    if not m:
        return None
    time_str, host, process, pid, message = m.groups()

    ts = sec_utils.parse_syslog_ts(time_str, year)
    event = None
    user = None
    ip = None
    port = None
    method = None
    invalid_user = False
    command = None

    if "Failed password for invalid user " in message:
        event = "failed"
        user = message.split("Failed password for invalid user ", 1)[1].split()[0]
        invalid_user = True
        ip = _extract_ip(message)
        port = _extract_port(message)
        method = "password"
    elif "Failed password for " in message:
        event = "failed"
        user = message.split("Failed password for ", 1)[1].split()[0]
        ip = _extract_ip(message)
        port = _extract_port(message)
        method = "password"
    elif "Accepted publickey for " in message:
        event = "accepted"
        user = message.split("Accepted publickey for ", 1)[1].split()[0]
        ip = _extract_ip(message)
        port = _extract_port(message)
        method = "publickey"
    elif "Accepted password for " in message:
        event = "accepted"
        user = message.split("Accepted password for ", 1)[1].split()[0]
        ip = _extract_ip(message)
        port = _extract_port(message)
        method = "password"
    elif message.startswith("sudo: "):
        event = "sudo"
        after = message.split("sudo: ", 1)[1]
        user = after.split()[0]
        cm = re.search(r"COMMAND=(.*)$", message)
        command = cm.group(1).strip() if cm else None
    elif "new user: name=" in message:
        event = "new_user"
        m2 = re.search(r"name=([^,]+)", message)
        user = m2.group(1) if m2 else None
    else:
        return None

    return {
        "ts": ts,
        "host": host,
        "process": process,
        "event": event,
        "user": user,
        "ip": ip,
        "port": port,
        "method": method,
        "invalid_user": invalid_user,
        "command": command,
    }


def load_auth(path=AUTH_LOG, year=2026):
    """Return the parsed auth events in file order (None lines dropped)."""
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parsed = parse_auth_line(line, year)
            if parsed is not None:
                events.append(parsed)
    return events


def parse_access_line(line):
    """Parse one combined-format nginx line into a dict, or None."""
    line = line.rstrip("\r\n")
    m = ACCESS_LINE_RE.match(line)
    if not m:
        return None
    ip, ts_str, method, path, status, size, referrer, agent = m.groups()
    from datetime import datetime

    ts = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S")
    size_int = 0 if size == "-" else int(size)
    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": size_int,
        "referrer": referrer,
        "agent": agent,
    }


def load_access(path=ACCESS_LOG):
    """Return the parsed web requests in file order (None lines dropped)."""
    requests = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parsed = parse_access_line(line)
            if parsed is not None:
                requests.append(parsed)
    return requests


def auth_summary(events):
    """Summarise auth events: failed, accepted, invalid_user, failed_ips,
    top_failed_ips (top 5 (ip, count), most failures first, ties A-Z)."""
    failed = [e for e in events if e["event"] == "failed"]
    accepted = [e for e in events if e["event"] == "accepted"]
    invalid_user_tries = [e for e in failed if e["invalid_user"]]
    failed_ips = {e["ip"] for e in failed if e["ip"]}
    counter = Counter(e["ip"] for e in failed if e["ip"])
    top5 = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return {
        "failed": len(failed),
        "accepted": len(accepted),
        "invalid_user": len(invalid_user_tries),
        "failed_ips": len(failed_ips),
        "top_failed_ips": top5,
    }


def _is_office(ip):
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip) in OFFICE_NET
    except ValueError:
        return False


def compromised_logins(events, min_failures=5):
    """External password logins after an IP already has >= min_failures
    failures. Returns list of {ts, ip, user, failures_before}."""
    failure_counts = {}
    results = []
    for e in sorted(events, key=lambda ev: ev["ts"]):
        ip = e["ip"]
        if _is_office(ip) or not ip:
            continue
        if e["event"] == "failed":
            failure_counts[ip] = failure_counts.get(ip, 0) + 1
        elif e["event"] == "accepted" and e["method"] == "password":
            before = failure_counts.get(ip, 0)
            if before >= min_failures:
                results.append({
                    "ts": e["ts"],
                    "ip": ip,
                    "user": e["user"],
                    "failures_before": before,
                })
    return results


def web_summary(requests):
    """Summarise web requests: requests, unique_ips, status_counts,
    client_errors, server_errors, top_404_ips (top 3)."""
    status_counts = Counter(r["status"] for r in requests)
    status_counts = dict(sorted(status_counts.items()))
    unique_ips = {r["ip"] for r in requests}
    client_errors = sum(1 for r in requests if 400 <= r["status"] < 500)
    server_errors = sum(1 for r in requests if r["status"] >= 500)
    c404 = Counter(r["ip"] for r in requests if r["status"] == 404)
    top404 = sorted(c404.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    return {
        "requests": len(requests),
        "unique_ips": len(unique_ips),
        "status_counts": status_counts,
        "client_errors": client_errors,
        "server_errors": server_errors,
        "top_404_ips": top404,
    }


def incident_timeline(auth_events, web_requests, ips):
    """Build a merged timeline for auth events from ips (plus every sudo and
    new_user event) and web requests from ips. Rows merged when consecutive
    rows share source, ip and activity."""
    ip_set = set(ips)
    rows = []
    for e in auth_events:
        if e["ip"] in ip_set or e["event"] in ("sudo", "new_user"):
            rows.append({
                "time": e["ts"],
                "source": "auth",
                "ip": e["ip"],
                "activity": e["event"],
                "detail": e["command"] if e["event"] == "sudo" else e["user"],
            })
    for r in web_requests:
        if r["ip"] in ip_set:
            rows.append({
                "time": r["ts"],
                "source": "web",
                "ip": r["ip"],
                "activity": "{} {}".format(r["method"], r["status"]),
                "detail": r["path"],
            })
    rows.sort(key=lambda r: (r["time"], 0 if r["source"] == "auth" else 1))

    merged = []
    for r in rows:
        prev = merged[-1] if merged else None
        if (prev and prev["source"] == r["source"]
                and prev["ip"] == r["ip"]
                and prev["activity"] == r["activity"]):
            prev["last"] = r["time"]
            prev["count"] += 1
        else:
            merged.append({
                "first": r["time"],
                "last": r["time"],
                "source": r["source"],
                "ip": r["ip"],
                "activity": r["activity"],
                "count": 1,
                "detail": r["detail"],
            })
    return merged


def write_timeline(rows, path=TIMELINE_PATH):
    """Write the timeline to a CSV and return the path."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["first", "last", "source", "ip", "activity", "count", "detail"])
        for r in rows:
            def fmt(dt):
                return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"
            writer.writerow([
                fmt(r["first"]), fmt(r["last"]), r["source"],
                r["ip"] if r["ip"] else "-", r["activity"], r["count"], r["detail"],
            ])
    return path


def main(argv=None):
    auth = load_auth()
    web = load_access()
    summary = auth_summary(auth)
    print("Auth events: {} (failed {}, accepted {}, invalid-user tries {})".format(
        len(auth), summary["failed"], summary["accepted"], summary["invalid_user"]))
    top = summary["top_failed_ips"]
    print("Top failed IPs: {}".format(
        ", ".join("{} ({})".format(ip, c) for ip, c in top)))
    for c in compromised_logins(auth):
        print("Compromised: {} from {} at {} (after {} failures)".format(
            c["user"], c["ip"],
            c["ts"].strftime("%Y-%m-%d %H:%M:%S"), c["failures_before"]))
    ws = web_summary(web)
    print("Web requests: {} from {} IPs; 4xx {}, 5xx {}".format(
        ws["requests"], ws["unique_ips"], ws["client_errors"], ws["server_errors"]))
    top404 = ws["top_404_ips"]
    print("Top 404 IP: {} ({})".format(top404[0][0], top404[0][1]))
    timeline = incident_timeline(auth, web, ["203.0.113.45", "203.0.113.77"])
    write_timeline(timeline)
    print("Timeline: {} rows saved to out/timeline.csv".format(len(timeline)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
