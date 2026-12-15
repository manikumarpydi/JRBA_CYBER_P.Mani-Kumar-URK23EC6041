# jrba-cyber-urk23ec6041

Job Role Based Assessment (JRBA) – Section 2: Practical Tasks
Job role: Cybersecurity Analyst / SOC Analyst (Fresher / Trainee)

## What this repository contains
Log triage, detection rules, phishing/risk analysis, the debugged helper
module with tests, and CI — for Sembaruthi Pharmacy (synthetic, offline).

## Prerequisites
- Python 3.10–3.13
- pytest (see requirements.txt)

## Setup
```
python -m venv .venv
# Windows: .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
```
Copy the starter-pack files into the repository unchanged:
- `data/auth.log`, `data/access.log`, `data/ground_truth.csv`
- `data/emails/mail1.eml` … `mail4.eml`
- `config/sshd_config`, `config/nginx.conf`
- `sec_utils.py` (top level)

Never commit `.venv/` or `out/` (see `.gitignore`).

## The 5 commands to run (from the repository's top folder)
| # | Command | Purpose |
|---|---------|---------|
| 1 | `python triage.py` | Task 1: parse logs, print triage summary, write `out/timeline.csv` |
| 2 | `python detections.py` | Task 2: detection rules, ATT&CK mapping, write `out/alerts.csv` |
| 3 | `python phishing.py` | Task 3: analyse emails, write `out/iocs.csv` |
| 4 | `python vulnreview.py` | Task 3: config review with CVSS, write `out/risk_register.csv` |
| 5 | `python -m pytest` | Task 4: run all automated tests |

## Repository layout
- `triage.py` — Task 1 log parser, summary, timeline
- `INCIDENT_REPORT.md` — Task 1 incident report
- `detections.py` — Task 2 detection rules + evaluation
- `rules/*.yml` — Task 2 six Sigma-style rules with MITRE ATT&CK tags
- `phishing.py` — Task 3 email analysis
- `vulnreview.py` — Task 3 configuration review (CVSS v3.1)
- `sec_utils.py` — Task 4 security helper module (6 bugs fixed)
- `tests/test_sec.py` — Task 4 automated tests (15+)
- `.github/workflows/tests.yml` — GitHub Actions CI
- `BUGS.md` — Task 4 list of the 6 bugs fixed
- `requirements.txt` — pytest
- `.gitignore` — `.venv/`, `__pycache__/`, `out/`

## Notes
- All analysis code uses the Python standard library only (no pandas).
- The evaluator replaces `data/` and `config/` with the official starter-pack copies.
- Register number `URK23EC6041` — this repository is `jrba-cyber-urk23ec6041`.
