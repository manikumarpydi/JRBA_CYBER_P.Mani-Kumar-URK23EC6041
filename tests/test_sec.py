import pytest
import detections
import phishing
import sec_utils
import triage
import vulnreview

@pytest.fixture(scope="module")
def auth():
    return triage.load_auth()

def test_auth_log_has_failed_logins(auth):
    assert sum(e["event"] == "failed" for e in auth) == 162

def test_defang_every_dot():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"

def test_cvss_known_vector():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

def test_lookalike_domain():
    assert phishing.is_lookalike("sembaruthl.example") is True

# ---- my own tests below ----

# --- sec_utils.py ---
def test_parse_syslog_ts_padded_day():
    assert sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026) == __import__("datetime").datetime(2026, 11, 8, 2, 10, 3)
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

# --- triage.py ---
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

def test_auth_summary_counts(auth):
    s = triage.auth_summary(auth)
    assert s["failed"] == 162
    assert s["accepted"] == 64
    assert s["invalid_user"] == 93
    assert s["failed_ips"] == 32
    assert s["top_failed_ips"][0] == ("203.0.113.45", 41)
    assert s["top_failed_ips"][-1] == ("10.20.0.31", 8)

def test_compromised_logins(auth):
    comps = triage.compromised_logins(auth)
    users = {c["user"] for c in comps}
    assert "backup" in users
    assert "support" in users
    for c in comps:
        assert c["failures_before"] >= 5

def test_web_summary():
    web = triage.load_access()
    s = triage.web_summary(web)
    assert s["requests"] == 6294
    assert s["unique_ips"] == 313
    assert s["client_errors"] == 738
    assert s["server_errors"] == 14
    assert s["status_counts"] == {200: 4751, 201: 282, 304: 509, 400: 2, 401: 559, 404: 177, 500: 14}
    assert s["top_404_ips"][0] == ("203.0.113.77", 14)

def test_incident_timeline_known_rows(auth):
    web = triage.load_access()
    tl = triage.incident_timeline(auth, web, ["203.0.113.45", "203.0.113.77"])
    assert tl[0]["source"] == "web"
    assert tl[0]["ip"] == "203.0.113.77"
    assert tl[0]["activity"] == "GET 404"
    assert tl[0]["count"] == 14
    assert tl[0]["detail"] == "/.env"
    fifth = tl[4]
    assert fifth["source"] == "auth"
    assert fifth["ip"] == "203.0.113.45"
    assert fifth["activity"] == "failed"
    assert fifth["count"] == 41
    last = tl[-1]
    assert last["source"] == "auth"
    assert last["ip"] == "-"
    assert last["activity"] == "sudo"
    assert last["detail"] == "/usr/bin/systemctl restart nginx"

def test_write_timeline_creates_file(tmp_path):
    rows = [{"first": None, "last": None, "source": "auth", "ip": None,
             "activity": "failed", "count": 1, "detail": "root"}]
    p = tmp_path / "timeline.csv"
    triage.write_timeline(rows, str(p))
    assert p.exists()
    content = p.read_text()
    assert "first,last,source,ip,activity,count,detail" in content

# --- detections.py ---
def test_max_in_window_example():
    from datetime import datetime, timedelta
    base = datetime(2026, 11, 17, 0, 0, 0)
    times = [base, base + timedelta(minutes=5), base + timedelta(minutes=5, seconds=1)]
    assert detections.max_in_window(times, 5) == 2
    assert detections.max_in_window([], 5) == 0

def test_detect_bruteforce_threshold_5(auth):
    alerts = detections.detect_bruteforce(auth, threshold=5, minutes=5)
    ips = {a["ip"] for a in alerts}
    assert {"10.20.0.31", "198.51.100.9", "203.0.113.45"} <= ips

def test_detect_password_spray(auth):
    alerts = detections.detect_password_spray(auth)
    ips = {a["ip"] for a in alerts}
    assert "198.51.100.23" in ips

def test_detect_new_account(auth):
    alerts = detections.detect_new_account(auth)
    users = {a["user"] for a in alerts}
    assert "support" in users
    for a in alerts:
        assert a["rule"] == "NEW_LOCAL_ACCOUNT"
        assert a["technique"] == "T1136.001"
        assert a["ip"] is None
        assert a["count"] == 1

def test_is_attack_path():
    assert detections.is_attack_path("/%2E%2E/etc/passwd") is True
    assert detections.is_attack_path("/.env") is True
    assert detections.is_attack_path("/index.html") is False

def test_detect_web_attacks(web=None):
    web = triage.load_access()
    alerts = detections.detect_web_attacks(web)
    first = [a for a in alerts if a["ip"] == "203.0.113.77"]
    assert len(first) == 1
    assert first[0]["technique"] == "T1190"
    assert first[0]["count"] == 11

def test_evaluate_basic():
    res = detections.evaluate(["a", "b"], ["b", "c"])
    assert res == {"tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5}

def test_threshold_table_shape(auth):
    truth_ips = {"203.0.113.45", "198.51.100.9"}
    rows = detections.threshold_table(auth, truth_ips)
    assert [r["threshold"] for r in rows] == [3, 5, 10, 20]
    assert all(set(r) == {"threshold", "tp", "fp", "fn", "precision", "recall"} for r in rows)

# --- phishing.py ---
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

# --- vulnreview.py ---
def test_parse_vector_missing_prefix_raises():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")

def test_parse_vector_missing_metric_raises():
    with pytest.raises(ValueError):
        vulnreview.parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N")

def test_cvss_web1_web3_app1():
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N") == 6.5
    assert vulnreview.cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1

def test_parse_nginx_directives():
    text = "autoindex on;\n# comment\nserver_tokens off;\n"
    d = vulnreview.nginx_directives(text)
    assert ("autoindex", "on") in d
    assert ("server_tokens", "off") in d
