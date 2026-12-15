import pytest
from datetime import datetime, timedelta

import detections
import phishing
import sec_utils
import triage
import vulnreview


def _auth_event(ts_str, process, event, user=None, ip=None, port=None,
                method=None, invalid_user=False, command=None):
    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    return {"ts": ts, "host": "pharm-web01", "process": process, "event": event,
            "user": user, "ip": ip, "port": port, "method": method,
            "invalid_user": invalid_user, "command": command}


def _web_request(ts_str, ip, method, path, status, size=100,
                 referrer="-", agent="-"):
    ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    return {"ts": ts, "ip": ip, "method": method, "path": path, "status": status,
            "size": size, "referrer": referrer, "agent": agent}


# ============ starter tests (from brief) ============

def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True


# ============ sec_utils.py tests ============

def test_parse_syslog_ts_padded_day():
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026) == \
        datetime(2026, 11, 8, 2, 10, 3)
    assert sec_utils.parse_syslog_ts("Nov 18 02:10:03", 2026).month == 11


def test_is_private_ip_ranges():
    assert sec_utils.is_private_ip("10.20.0.31") is True
    assert sec_utils.is_private_ip("172.31.5.1") is True
    assert sec_utils.is_private_ip("192.168.1.5") is True
    assert sec_utils.is_private_ip("100.64.0.1") is False
    assert sec_utils.is_private_ip("203.0.113.45") is False


def test_shannon_entropy_bits():
    assert sec_utils.shannon_entropy("") == 0.0
    assert sec_utils.shannon_entropy("aaaa") == 0.0
    assert sec_utils.shannon_entropy("ab") == 1.0
    assert sec_utils.shannon_entropy("abcd") == 2.0


def test_roundup_cvss():
    assert sec_utils.roundup(4.02) == 4.1
    assert sec_utils.roundup(4.0) == 4.0
    assert sec_utils.roundup(7.51) == 7.6


def test_cvss_severity_boundaries():
    assert sec_utils.cvss_severity(0.0) == "None"
    assert sec_utils.cvss_severity(3.9) == "Low"
    assert sec_utils.cvss_severity(4.0) == "Medium"
    assert sec_utils.cvss_severity(6.9) == "Medium"
    assert sec_utils.cvss_severity(7.0) == "High"
    assert sec_utils.cvss_severity(8.9) == "High"
    assert sec_utils.cvss_severity(9.0) == "Critical"
    assert sec_utils.cvss_severity(10.0) == "Critical"


def test_levenshtein():
    assert sec_utils.levenshtein("sembaruthi", "sembaruthl") == 1
    assert sec_utils.levenshtein("kitten", "sitting") == 3
    assert sec_utils.levenshtein("", "abc") == 3


def test_sha256_hex_lower():
    h = sec_utils.sha256_hex(b"hello")
    assert len(h) == 64
    assert h == h.lower()


# ============ triage.py tests ============

def test_parse_auth_line_failed_invalid_user():
    line = "Nov 18 02:10:03 pharm-web01 sshd[2101]: Failed password for invalid user admin from 203.0.113.45 port 40130 ssh2"
    e = triage.parse_auth_line(line)
    assert e is not None
    assert e["event"] == "failed"
    assert e["user"] == "admin"
    assert e["ip"] == "203.0.113.45"
    assert e["port"] == 40130
    assert e["method"] == "password"
    assert e["invalid_user"] is True


def test_parse_auth_line_accepted_publickey():
    line = "Nov 18 02:10:03 pharm-web01 sshd[3001]: Accepted publickey for deploy from 10.20.0.15 port 51522 ssh2"
    e = triage.parse_auth_line(line)
    assert e["event"] == "accepted"
    assert e["user"] == "deploy"
    assert e["method"] == "publickey"
    assert e["invalid_user"] is False


def test_parse_auth_line_sudo():
    line = "Nov 18 10:05:12 pharm-web01 sudo: backup : TTY=pts/0 ; PWD=/home/backup ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
    e = triage.parse_auth_line(line)
    assert e["event"] == "sudo"
    assert e["user"] == "backup"
    assert e["command"] == "/usr/bin/systemctl restart nginx"
    assert e["ip"] is None


def test_parse_auth_line_new_user():
    line = "Nov 18 02:47:30 pharm-web01 useradd[3301]: new user: name=support, UID=1007, GID=1007, home=/home/support"
    e = triage.parse_auth_line(line)
    assert e["event"] == "new_user"
    assert e["user"] == "support"
    assert e["ip"] is None


def test_parse_auth_line_other_returns_none():
    assert triage.parse_auth_line("Nov 18 02:10:03 pharm-web01 CRON[123]: (root) CMD ( ... )") is None


def test_auth_summary_inline():
    events = [
        _auth_event("2026-11-18 02:10:00", "sshd", "failed", "root", "203.0.113.45", 40122, "password"),
        _auth_event("2026-11-18 02:10:01", "sshd", "failed", "admin", "203.0.113.45", 40123, "password", invalid_user=True),
        _auth_event("2026-11-18 02:10:02", "sshd", "accepted", "deploy", "10.20.0.15", 51522, "publickey"),
        _auth_event("2026-11-18 02:10:03", "sshd", "failed", "root", "198.51.100.9", 40124, "password"),
    ]
    s = triage.auth_summary(events)
    assert s["failed"] == 3
    assert s["accepted"] == 1
    assert s["invalid_user"] == 1
    assert s["failed_ips"] == 2
    assert s["top_failed_ips"][0] == ("203.0.113.45", 2)


def test_compromised_logins_inline():
    events = [
        _auth_event("2026-11-18 02:10:00", "sshd", "failed", "root", "203.0.113.45", 40122, "password"),
        _auth_event("2026-11-18 02:10:01", "sshd", "failed", "admin", "203.0.113.45", 40123, "password"),
        _auth_event("2026-11-18 02:10:02", "sshd", "failed", "root", "203.0.113.45", 40124, "password"),
        _auth_event("2026-11-18 02:10:03", "sshd", "failed", "admin", "203.0.113.45", 40125, "password"),
        _auth_event("2026-11-18 02:10:04", "sshd", "failed", "root", "203.0.113.45", 40126, "password"),
        _auth_event("2026-11-18 02:19:07", "sshd", "accepted", "backup", "203.0.113.45", 50000, "password"),
    ]
    comps = triage.compromised_logins(events, min_failures=5)
    assert len(comps) == 1
    assert comps[0]["user"] == "backup"
    assert comps[0]["ip"] == "203.0.113.45"
    assert comps[0]["failures_before"] == 5


def test_web_summary_inline():
    requests = [
        _web_request("2026-11-17 22:14:02", "203.0.113.77", "GET", "/.env", 404),
        _web_request("2026-11-17 22:14:03", "203.0.113.77", "GET", "/.env", 404),
        _web_request("2026-11-17 22:14:04", "10.20.0.15", "GET", "/index.html", 200),
        _web_request("2026-11-17 22:14:05", "203.0.113.77", "POST", "/api/login", 401),
        _web_request("2026-11-17 22:14:06", "203.0.113.77", "POST", "/api/login", 500),
    ]
    s = triage.web_summary(requests)
    assert s["requests"] == 5
    assert s["unique_ips"] == 2
    assert s["client_errors"] == 3  # two 404 + one 401
    assert s["server_errors"] == 1  # one 500
    assert s["status_counts"] == {200: 1, 401: 1, 404: 2, 500: 1}
    assert s["top_404_ips"][0] == ("203.0.113.77", 2)


def test_incident_timeline_inline():
    auth_events = [
        _auth_event("2026-11-18 02:10:00", "sshd", "failed", "root", "203.0.113.45", 40122, "password"),
        _auth_event("2026-11-18 02:19:07", "sshd", "accepted", "backup", "203.0.113.45", 50000, "password"),
        _auth_event("2026-11-18 10:05:12", "sudo", "sudo", "backup", None, None, None, command="/usr/bin/systemctl restart nginx"),
    ]
    web_requests = [
        _web_request("2026-11-17 22:14:02", "203.0.113.77", "GET", "/.env", 404),
    ]
    tl = triage.incident_timeline(auth_events, web_requests, ["203.0.113.45", "203.0.113.77"])
    # web row first (same timestamp ordering: web before auth at same second, but here different times)
    web_rows = [r for r in tl if r["source"] == "web"]
    auth_rows = [r for r in tl if r["source"] == "auth"]
    assert len(web_rows) == 1
    assert web_rows[0]["ip"] == "203.0.113.77"
    assert web_rows[0]["activity"] == "GET 404"
    assert web_rows[0]["detail"] == "/.env"
    sudo_rows = [r for r in auth_rows if r["activity"] == "sudo"]
    assert len(sudo_rows) == 1
    assert sudo_rows[0]["ip"] is None
    assert sudo_rows[0]["detail"] == "/usr/bin/systemctl restart nginx"


def test_write_timeline_creates_file(tmp_path):
    rows = [{"first": None, "last": None, "source": "auth", "ip": None,
             "activity": "failed", "count": 1, "detail": "root"}]
    p = tmp_path / "timeline.csv"
    triage.write_timeline(rows, str(p))
    assert p.exists()
    content = p.read_text()
    assert "first,last,source,ip,activity,count,detail" in content


# ============ detections.py tests ============

def test_max_in_window_example():
    base = datetime(2026, 11, 17, 0, 0, 0)
    times = [base, base + timedelta(minutes=5), base + timedelta(minutes=5, seconds=1)]
    assert detections.max_in_window(times, 5) == 2
    assert detections.max_in_window([], 5) == 0


def test_detect_bruteforce_inline():
    now = datetime(2026, 11, 18, 2, 10, 0)
    events = []
    for i in range(12):
        events.append(_auth_event(
            (now + timedelta(seconds=i * 10)).strftime("%Y-%m-%d %H:%M:%S"),
            "sshd", "failed", "root", "203.0.113.45", 40000 + i, "password"))
    alerts = detections.detect_bruteforce(events, threshold=10, minutes=5)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "SSH_BRUTE_FORCE"
    assert alerts[0]["technique"] == "T1110.001"
    assert alerts[0]["ip"] == "203.0.113.45"
    assert alerts[0]["count"] == 12


def test_detect_password_spray_inline():
    now = datetime(2026, 11, 18, 2, 0, 0)
    events = []
    for i in range(12):
        events.append(_auth_event(
            (now + timedelta(seconds=i * 30)).strftime("%Y-%m-%d %H:%M:%S"),
            "sshd", "failed", f"user{i}", "198.51.100.23", 40000 + i, "password"))
    alerts = detections.detect_password_spray(events, min_users=10, minutes=60)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "SSH_PASSWORD_SPRAY"
    assert alerts[0]["technique"] == "T1110.003"
    assert alerts[0]["ip"] == "198.51.100.23"
    assert alerts[0]["count"] == 12


def test_detect_login_after_bruteforce_inline():
    events = [
        _auth_event("2026-11-18 02:10:00", "sshd", "failed", "root", "203.0.113.45", 40122, "password"),
        _auth_event("2026-11-18 02:10:01", "sshd", "failed", "admin", "203.0.113.45", 40123, "password"),
        _auth_event("2026-11-18 02:10:02", "sshd", "failed", "root", "203.0.113.45", 40124, "password"),
        _auth_event("2026-11-18 02:10:03", "sshd", "failed", "admin", "203.0.113.45", 40125, "password"),
        _auth_event("2026-11-18 02:10:04", "sshd", "failed", "root", "203.0.113.45", 40126, "password"),
        _auth_event("2026-11-18 02:19:07", "sshd", "accepted", "backup", "203.0.113.45", 50000, "password"),
    ]
    alerts = detections.detect_login_after_bruteforce(events, min_failures=5)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "LOGIN_AFTER_BRUTE_FORCE"
    assert alerts[0]["technique"] == "T1078"
    assert alerts[0]["user"] == "backup"
    assert alerts[0]["ip"] == "203.0.113.45"


def test_detect_new_account_inline():
    events = [
        _auth_event("2026-11-18 02:47:30", "useradd", "new_user", "support", None, None, None),
    ]
    alerts = detections.detect_new_account(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "NEW_LOCAL_ACCOUNT"
    assert alerts[0]["technique"] == "T1136.001"
    assert alerts[0]["ip"] is None
    assert alerts[0]["user"] == "support"
    assert alerts[0]["count"] == 1


def test_detect_credential_stuffing_inline():
    now = datetime(2026, 11, 18, 2, 0, 0)
    requests = []
    for i in range(12):
        requests.append(_web_request(
            (now + timedelta(seconds=i * 5)).strftime("%Y-%m-%d %H:%M:%S"),
            "203.0.113.45", "POST", "/api/login", 401))
    alerts = detections.detect_credential_stuffing(requests, threshold=10, minutes=10)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "WEB_CREDENTIAL_STUFFING"
    assert alerts[0]["technique"] == "T1110.004"
    assert alerts[0]["ip"] == "203.0.113.45"
    assert alerts[0]["count"] == 12


def test_stuffing_successes_inline():
    requests = [
        _web_request("2026-11-18 02:00:00", "203.0.113.45", "POST", "/api/login", 200),
        _web_request("2026-11-18 02:01:00", "10.20.0.15", "POST", "/api/login", 200),
    ]
    succ = detections.stuffing_successes(requests, ["203.0.113.45"])
    assert len(succ) == 1
    assert succ[0][1] == "203.0.113.45"


def test_is_attack_path():
    assert detections.is_attack_path("/%2E%2E/etc/passwd") is True
    assert detections.is_attack_path("/.env") is True
    assert detections.is_attack_path("/index.html") is False


def test_detect_web_attacks_inline():
    requests = [
        _web_request("2026-11-17 22:14:02", "203.0.113.77", "GET", "/.env", 404),
        _web_request("2026-11-17 22:14:03", "203.0.113.77", "GET", "/etc/passwd", 404),
        _web_request("2026-11-17 22:14:04", "10.20.0.15", "GET", "/index.html", 200),
    ]
    alerts = detections.detect_web_attacks(requests)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "WEB_ATTACK_PATTERN"
    assert alerts[0]["technique"] == "T1190"
    assert alerts[0]["ip"] == "203.0.113.77"
    assert alerts[0]["count"] == 2


def test_evaluate_basic():
    res = detections.evaluate(["a", "b"], ["b", "c"])
    assert res == {"tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5}


def test_threshold_table_inline():
    now = datetime(2026, 11, 18, 2, 0, 0)
    events = []
    for i in range(12):
        events.append(_auth_event(
            (now + timedelta(seconds=i * 10)).strftime("%Y-%m-%d %H:%M:%S"),
            "sshd", "failed", "root", "203.0.113.45", 40000 + i, "password"))
    truth_ips = {"203.0.113.45"}
    rows = detections.threshold_table(events, truth_ips, thresholds=(3, 5, 10, 20))
    assert [r["threshold"] for r in rows] == [3, 5, 10, 20]
    assert all(set(r) == {"threshold", "tp", "fp", "fn", "precision", "recall"} for r in rows)


# ============ phishing.py tests ============

def test_is_lookalike_true_and_false():
    assert phishing.is_lookalike("sembaruthl.example") is True
    assert phishing.is_lookalike("sembaruth1-portal.example") is True
    assert phishing.is_lookalike("shop.sembaruthi.example") is False
    assert phishing.is_lookalike("medilink-distributors.example") is False
    assert phishing.is_lookalike(None) is False
    assert phishing.is_lookalike("") is False


def test_verdict_boundaries():
    assert phishing.verdict(6) == "phishing"
    assert phishing.verdict(5) == "suspicious"
    assert phishing.verdict(3) == "suspicious"
    assert phishing.verdict(2) == "clean"
    assert phishing.verdict(0) == "clean"


# ============ vulnreview.py tests ============

def test_parse_vector_missing_prefix_raises():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def test_parse_vector_missing_metric_raises():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N")


def test_cvss_web1_web3_app1():
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N") == 6.5
    assert vulnreview.cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1


def test_parse_nginx_directives():
    text = "autoindex on;\n# comment\nserver_tokens off;\n"
    d = vulnreview.nginx_directives(text)
    assert ("autoindex", "on") in d
    assert ("server_tokens", "off") in d
