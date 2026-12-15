"""Task 3 Part 1 - Phishing email header, link and attachment analysis.

Reads each .eml as text (never in an email app), extracts authentication
results, sender domains, URLs, link mismatches, attachments and the
originating IP, then scores each email for phishing likelihood.
Standard library only.
"""
import csv
import glob
import os
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

import sec_utils

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

URL_RE = re.compile(r"https?://[^\s\"'<>]+")
DANGEROUS_EXT = (".html", ".htm", ".exe", ".js", ".zip", ".iso", ".scr", ".vbs")
SUBJECT_KEYWORDS = ["urgent", "suspend", "overdue", "immediately", "verify",
                    "won", "winner", "prize", "gift", "today", "confidential"]
BODY_KEYWORDS = ["bank transfer", "wire transfer", "gift card", "upi"]


def load_email(path):
    """Load and parse an .eml file opened in binary mode."""
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def auth_results(msg):
    """Read every Authentication-Results header and return
    {"spf", "dkim", "dmarc"} - the word after spf=/dkim=/dmarc=, lower case,
    or "none" if missing."""
    result = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for h in msg.get_all("Authentication-Results", []):
        text = str(h)
        for key in ("spf", "dkim", "dmarc"):
            if result[key] == "none":
                m = re.search(key + r"=([^\s()]+)", text, re.IGNORECASE)
                if m:
                    result[key] = m.group(1).lower()
    return result


def sender_domains(msg):
    """{"from", "return_path", "reply_to"}: the lower-case domain after @ of
    each address, or None if the header is missing."""
    def domain(header):
        addr = msg.get(header)
        if not addr:
            return None
        _, emailaddr = parseaddr(addr)
        if "@" in emailaddr:
            return emailaddr.rsplit("@", 1)[1].lower()
        return None
    return {"from": domain("From"), "return_path": domain("Return-Path"),
            "reply_to": domain("Reply-To")}


def body_texts(msg):
    """The text/plain and text/html parts that are not attachments, as a list
    of (content_type, text)."""
    result = []
    for part in msg.walk():
        ct = part.get_content_type()
        if ct not in ("text/plain", "text/html"):
            continue
        if part.get_content_disposition() == "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")
        result.append((ct, text))
    return result


def extract_urls(msg):
    """All URLs in the body parts, unique and sorted, without a trailing
    . , or )."""
    urls = []
    for _, text in body_texts(msg):
        for u in URL_RE.findall(text):
            while u and u[-1] in ".,)":
                u = u[:-1]
            urls.append(u)
    return sorted(set(urls))


class _LinkParser(HTMLParser):
    """Collect (visible_text, href) for every <a> tag."""
    def __init__(self):
        super().__init__()
        self.links = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._current = {"href": dict(attrs).get("href", ""), "text": ""}

    def handle_data(self, data):
        if self._current is not None:
            self._current["text"] += data

    def handle_endtag(self, tag):
        if tag == "a" and self._current is not None:
            self.links.append((self._current["text"], self._current["href"]))
            self._current = None


def link_mismatches(msg):
    """In the HTML parts, every <a> whose visible text starts with "http" and
    whose domain differs from its href's domain, as (text, href)."""
    mismatches = []
    for ct, text in body_texts(msg):
        if ct != "text/html":
            continue
        parser = _LinkParser()
        parser.feed(text)
        for visible, href in parser.links:
            if visible.strip().lower().startswith("http"):
                d_visible = sec_utils.url_domain(visible)
                d_href = sec_utils.url_domain(href)
                if d_visible and d_href and d_visible != d_href:
                    mismatches.append((visible, href))
    return mismatches


def attachments(msg):
    """[{"filename", "size", "sha256"}] for every part that has a file name."""
    result = []
    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            filename = part.get_filename()
            if not filename:
                continue
            data = part.get_payload(decode=True) or b""
            result.append({
                "filename": filename,
                "size": len(data),
                "sha256": sec_utils.sha256_hex(data),
            })
    return result


def originating_ip(msg):
    """The IP in square brackets in the last (bottom-most) Received header."""
    received = msg.get_all("Received", [])
    if not received:
        return None
    m = re.search(r"\[(\d+\.\d+\.\d+\.\d+)\]", received[-1])
    return m.group(1) if m else None


def is_lookalike(domain):
    """True if the registered domain (last 2 labels) is not TRUSTED and any
    dash-split part of its first label is within edit distance 2 of BRAND."""
    if not domain:
        return False
    domain = domain.lower().strip(".")
    labels = domain.split(".")
    registered = ".".join(labels[-2:]) if len(labels) >= 2 else domain
    if registered == TRUSTED:
        return False
    first_label = registered.split(".")[0]
    for part in first_label.split("-"):
        if sec_utils.levenshtein(part, BRAND) <= 2:
            return True
    return False


def score_email(msg):
    """(score, reasons) using the points table; each line counts at most once."""
    score = 0
    reasons = []
    auth = auth_results(msg)
    domains = sender_domains(msg)
    urls = extract_urls(msg)

    if auth["spf"] != "pass":
        score += 2
        reasons.append("SPF result is not pass")
    if auth["dkim"] != "pass":
        score += 1
        reasons.append("DKIM result is not pass")
    if auth["dmarc"] == "fail":
        score += 2
        reasons.append("DMARC result is fail")
    if (domains["reply_to"] and domains["from"]
            and domains["reply_to"] != domains["from"]):
        score += 2
        reasons.append("Reply-To domain differs from From domain")
    if (domains["return_path"] and domains["from"]
            and domains["return_path"] != domains["from"]):
        score += 1
        reasons.append("Return-Path domain differs from From domain")
    if is_lookalike(domains["from"]):
        score += 3
        reasons.append("From domain is a look-alike")
    if link_mismatches(msg):
        score += 3
        reasons.append("A link's visible URL and real href go to different domains")
    if any(urlparse(u).hostname and is_lookalike(urlparse(u).hostname) for u in urls):
        score += 2
        reasons.append("A URL's domain is a look-alike")
    if any(u.lower().startswith("http://") for u in urls):
        score += 1
        reasons.append("A URL starts with http://")
    if any(a["filename"].lower().endswith(DANGEROUS_EXT) for a in attachments(msg)):
        score += 2
        reasons.append("An attachment ends with a dangerous extension")
    if any(k in str(msg.get("Subject", "")).lower() for k in SUBJECT_KEYWORDS):
        score += 1
        reasons.append("Subject contains an urgent/keyword")
    body = " ".join(t for _, t in body_texts(msg)).lower()
    if any(k in body for k in BODY_KEYWORDS):
        score += 2
        reasons.append("Body mentions bank/wire transfer, gift card or UPI")

    return score, reasons


def verdict(score):
    """6 or more -> phishing, 3-5 -> suspicious, 0-2 -> clean."""
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


def analyse(path):
    """{"file", "from", "subject", "auth", "score", "verdict", "reasons"}."""
    msg = load_email(path)
    score, reasons = score_email(msg)
    return {
        "file": os.path.basename(path),
        "from": sender_domains(msg)["from"],
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons,
    }


def iocs(path):
    """Indicators of compromise as (type, value, source_file) rows:
    ip, then non-trusted domains (A-Z), then non-trusted URLs, then sha256
    of attachments. Values are defanged."""
    msg = load_email(path)
    source = os.path.basename(path)
    rows = []
    ip = originating_ip(msg)
    if ip:
        rows.append(("ip", sec_utils.defang(ip), source))

    domains = set()
    for d in sender_domains(msg).values():
        if d:
            domains.add(d)
    for u in extract_urls(msg):
        host = urlparse(u).hostname
        if host:
            domains.add(host)

    def registered(d):
        labels = d.lower().split(".")
        return ".".join(labels[-2:]) if len(labels) >= 2 else d

    for d in sorted(d for d in domains if registered(d) != TRUSTED):
        rows.append(("domain", sec_utils.defang(d), source))
    for u in sorted(u for u in extract_urls(msg)
                    if urlparse(u).hostname and registered(urlparse(u).hostname) != TRUSTED):
        rows.append(("url", sec_utils.defang(u), source))
    for a in attachments(msg):
        rows.append(("sha256", a["sha256"], source))
    return rows


def write_iocs(rows, path="out/iocs.csv"):
    """Write IOC rows to CSV and return the path."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value", "source"])
        for row in rows:
            writer.writerow(list(row))
    return path


def main(argv=None):
    files = sorted(glob.glob("data/emails/*.eml"))
    phishing_iocs = []
    for path in files:
        res = analyse(path)
        auth = res["auth"]
        print("{}: score {} -> {} (spf={} dkim={} dmarc={})".format(
            res["file"], res["score"], res["verdict"],
            auth["spf"], auth["dkim"], auth["dmarc"]))
        if res["verdict"] == "phishing":
            phishing_iocs.extend(iocs(path))
    write_iocs(phishing_iocs)
    print("IOCs: {} saved to out/iocs.csv".format(len(phishing_iocs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
