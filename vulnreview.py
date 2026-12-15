"""Task 3 Part 2 - Configuration review with CVSS v3.1 scores.

Audits config/sshd_config and config/nginx.conf and builds a risk register
with CVSS v3.1 base scores. Standard library only.
"""
import csv
import os
import re
import sys

import sec_utils

CVSS_PREFIX = "CVSS:3.1/"
_REQUIRED_METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.0, "L": 0.22, "H": 0.56},
    "I": {"N": 0.0, "L": 0.22, "H": 0.56},
    "A": {"N": 0.0, "L": 0.22, "H": 0.56},
}


def parse_vector(vector):
    """{'AV': 'N', 'AC': 'L', ...}; raise ValueError if it does not start
    with CVSS:3.1 or any of the 8 metrics is missing."""
    if not isinstance(vector, str) or not vector.startswith(CVSS_PREFIX):
        raise ValueError("vector must start with CVSS:3.1/")
    metrics = {}
    for part in vector[len(CVSS_PREFIX):].split("/"):
        if ":" not in part:
            raise ValueError("bad metric segment: " + part)
        k, v = part.split(":", 1)
        metrics[k] = v
    for key in _REQUIRED_METRICS:
        if key not in metrics:
            raise ValueError("missing metric: " + key)
    return metrics


def cvss31_base_score(vector):
    """CVSS v3.1 base score (0-10), rounded up to 1 decimal via roundup."""
    m = parse_vector(vector)
    av = _WEIGHTS["AV"][m["AV"]]
    ac = _WEIGHTS["AC"][m["AC"]]
    ui = _WEIGHTS["UI"][m["UI"]]
    if m["S"] == "C":
        pr = {"N": 0.85, "L": 0.68, "H": 0.50}[m["PR"]]
    else:
        pr = {"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
    c = _WEIGHTS["C"][m["C"]]
    i = _WEIGHTS["I"][m["I"]]
    a = _WEIGHTS["A"][m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if iss <= 0:
        return 0.0
    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if m["S"] == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)
    return sec_utils.roundup(score)


def parse_sshd_config(text):
    """{keyword lower: value} - keep the FIRST value for each keyword,
    ignore later repeats, skip blanks and comments."""
    result = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            key, val = parts
            key = key.lower()
            if key not in result:
                result[key] = val
    return result


def nginx_directives(text):
    """[(name, value)] for every line that ends with ";" after removing
    comments (# to end of line)."""
    result = []
    for line in text.splitlines():
        line = re.sub(r"#.*$", "", line)
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.endswith(";"):
            stripped = stripped[:-1].strip()
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            result.append((parts[0], parts[1]))
        elif parts:
            result.append((parts[0], ""))
    return result


def _finding(fid, asset, setting, found, recommended, vector):
    score = sec_utils.cvss31_base_score("CVSS:3.1/" + vector)
    return {
        "id": fid,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score),
    }


def _found(cfg, key):
    v = cfg.get(key)
    return v if v is not None else "(not set)"


def audit_sshd(text):
    """Findings for weak sshd settings."""
    cfg = parse_sshd_config(text)
    findings = []

    # SSH-1 PermitRootLogin (default prohibit-password) - weak when not no/prohibit-password
    v = cfg.get("permitrootlogin")
    if v is None or v.lower() not in ("no", "prohibit-password"):
        findings.append(_finding("SSH-1", "sshd", "permitrootlogin",
                                 _found(cfg, "permitrootlogin"), "no",
                                 "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    # SSH-2 PasswordAuthentication (default yes) - weak when not no
    v = cfg.get("passwordauthentication")
    if v is None or v.lower() != "no":
        findings.append(_finding("SSH-2", "sshd", "passwordauthentication",
                                 _found(cfg, "passwordauthentication"),
                                 "no (keys only)",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"))

    # SSH-3 MaxAuthTries (default 6) - weak when more than 4
    v = cfg.get("maxauthtries")
    if v is not None:
        try:
            if int(v) > 4:
                findings.append(_finding("SSH-3", "sshd", "maxauthtries",
                                         v, "4 or less",
                                         "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"))
        except ValueError:
            findings.append(_finding("SSH-3", "sshd", "maxauthtries",
                                     v, "4 or less",
                                     "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"))

    # SSH-4 PermitEmptyPasswords (default no) - weak when not no
    v = cfg.get("permitemptypasswords")
    if v is None or v.lower() != "no":
        findings.append(_finding("SSH-4", "sshd", "permitemptypasswords",
                                 _found(cfg, "permitemptypasswords"), "no",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))

    # SSH-5 X11Forwarding (default no) - weak when not no
    v = cfg.get("x11forwarding")
    if v is None or v.lower() != "no":
        findings.append(_finding("SSH-5", "sshd", "x11forwarding",
                                 _found(cfg, "x11forwarding"), "no",
                                 "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"))

    # SSH-6 AllowUsers (not set) - weak when not set
    if "allowusers" not in cfg:
        findings.append(_finding("SSH-6", "sshd", "allowusers", "(not set)",
                                 "AllowUsers with the named admin accounts",
                                 "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"))

    return findings


def audit_nginx(text):
    """Findings for weak nginx settings."""
    directives = nginx_directives(text)
    directive_map = {}
    for name, value in directives:
        directive_map.setdefault(name.lower(), value)

    findings = []

    # WEB-1 autoindex - weak when any autoindex on
    v = directive_map.get("autoindex")
    if v is not None and v.lower() == "on":
        findings.append(_finding("WEB-1", "nginx", "autoindex", v, "off (never list folders)",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"))

    # WEB-2 server_tokens - weak when first value is not off
    v = directive_map.get("server_tokens")
    if v is None:
        findings.append(_finding("WEB-2", "nginx", "server_tokens",
                                 "(not set = on)", "off",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"))
    elif v.lower() != "off":
        findings.append(_finding("WEB-2", "nginx", "server_tokens", v, "off",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"))

    # WEB-3 limit_req - weak when no limit_req directive
    if "limit_req" not in directive_map:
        findings.append(_finding("WEB-3", "nginx", "limit_req", "(not set)",
                                 "limit_req on /api/login",
                                 "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"))

    # WEB-4 ssl_protocols - weak when lists TLSv1 or TLSv1.1
    v = directive_map.get("ssl_protocols")
    if v is not None:
        tokens = v.split()
        if any(tok in ("TLSv1", "TLSv1.1") for tok in tokens):
            findings.append(_finding("WEB-4", "nginx", "ssl_protocols", v,
                                     "TLSv1.2 TLSv1.3",
                                     "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"))

    # WEB-5 add_header Strict-Transport-Security - weak when no HSTS header
    has_hsts = any(name.lower() == "add_header"
                   and value.strip().lower().startswith("strict-transport-security")
                   for name, value in directives)
    if not has_hsts:
        findings.append(_finding("WEB-5", "nginx", "add_header Strict-Transport-Security",
                                 "(not set)", "max-age=31536000",
                                 "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"))

    return findings


def _app_findings():
    """The 2 shop web app findings (always present)."""
    return [
        _finding("APP-1", "shop web app", "/search?q=",
                 "always - seen in the logs: <script> is sent back in the page (200)",
                 "encode output; add a Content-Security-Policy",
                 "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
        _finding("APP-2", "shop web app", "/product?id=",
                 "always - seen in the logs: SQL text in id gives HTTP 500",
                 "parameterised SQL queries; validate id as a number",
                 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ]


def risk_register(sshd_text, nginx_text):
    """Findings of both audits plus the 2 APP findings, sorted by score
    (highest first) then id."""
    findings = audit_sshd(sshd_text) + audit_nginx(nginx_text) + _app_findings()
    findings.sort(key=lambda r: (-r["score"], r["id"]))
    return findings


def write_register(rows, path="out/risk_register.csv"):
    """Write the risk register to CSV and return the path."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "asset", "setting", "found", "recommended",
                         "vector", "score", "severity"])
        for r in rows:
            writer.writerow([r["id"], r["asset"], r["setting"], r["found"],
                             r["recommended"], r["vector"], r["score"],
                             r["severity"]])
    return path


def main(argv=None):
    with open("config/sshd_config", "r", encoding="utf-8", errors="replace") as f:
        sshd_text = f.read()
    with open("config/nginx.conf", "r", encoding="utf-8", errors="replace") as f:
        nginx_text = f.read()
    register = risk_register(sshd_text, nginx_text)
    from collections import Counter
    sev = Counter(r["severity"] for r in register)
    print("Findings: {} (Critical {}, High {}, Medium {}, Low {})".format(
        len(register), sev.get("Critical", 0), sev.get("High", 0),
        sev.get("Medium", 0), sev.get("Low", 0)))
    for r in register[:3]:
        print("{} {} = {}: {} {}".format(
            r["id"], r["setting"], r["found"], r["score"], r["severity"]))
    write_register(register)
    return 0


if __name__ == "__main__":
    sys.exit(main())
