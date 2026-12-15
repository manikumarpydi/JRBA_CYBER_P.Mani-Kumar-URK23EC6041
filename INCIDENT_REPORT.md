# Incident Report – Sembaruthi Pharmacy

**To:** Arul Selvam, Managing Director  
**From:** Trainee Cybersecurity Analyst  
**Date:** 20 November 2026  
**Subject:** Server break-in on pharm-web01 (17–19 November 2026)

## Summary
Someone broke into the rented server pharm-web01 between 17 and 18 November
2026. The attacker guessed the SSH password for the `backup` account after a
brute-force attack, then created a new local account called `support` that no
one on the IT team recognised. The same IP (203.0.113.45) also sent phishing
emails to staff, so the server break-in and the fake emails are part of one
campaign.

## Timeline
The timeline below is generated from `out/timeline.csv` by `triage.py`. All
times are IST.

| First | Last | Source | IP | Activity | Count | Detail |
|-------|------|--------|----|----------|-------|--------|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | /.env |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | backup |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | backup |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | support |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | /usr/bin/systemctl restart nginx |

The first row (203.0.113.77 repeatedly requesting /.env) is **not part of the
attacker's successful intrusion**. It is reconnaissance from a different IP
(probing for an exposed environment file). It is included because the timeline
covers both attacker IPs we monitor, but the actual compromise was carried out
from 203.0.113.45.

## Impact
The attacker obtained:
- Interactive SSH access to pharm-web01 as the `backup` user, then as `support`.
- The ability to run commands as root (a sudo command to restart nginx was
  run from the IT office IP 10.20.0.31 after the accounts existed).
- A persistent foothold through the newly created `support` account (UID 1007).

Customer data and prescription uploads may have been accessible once the
attacker had a shell on the server. Assume the worst and treat credentials
and data on pharm-web01 as potentially exposed.

## Containment (first hour)
1. Disable the `support` and `backup` SSH accounts immediately; force a
   password reset for `backup`.
2. Block 203.0.113.45 and 203.0.113.77 at the network edge.
3. Take pharm-web01 offline or isolate it from the office network (10.20.0.0/16).
4. Reset all SSH keys and passwords for the IT team; do not reuse `backup`'s
   credentials anywhere else.

## Eradication and recovery
1. Rebuild pharm-web01 from a known-good image or wipe and reinstall.
2. Re-apply a hardened SSH configuration (disable root login, password
   authentication, empty passwords; enforce key-only login and an `AllowUsers`
   list).
3. Restore the shop and customer data from the last known-good backup taken
   before 17 November 2026.
4. Re-enable the server only after the detections in Task 2 are live.

## Lessons learned
- Counting failures is not enough: 203.0.113.45 failed 41 times and then
  logged in. Context (external IP, what happened next) turns a log into a
  finding.
- The password-spray IP (198.51.100.23) stayed under the brute-force
  threshold by trying one user every ~80 seconds. We need several rules
  looking at the same logs in different ways.
- mail4 passed SPF, DKIM and DMARC yet was still phishing because it came
  from a look-alike domain (sembaruthl.example). A pass is not a green light.
- Fix the two highest risks first: PermitRootLogin and PasswordAuthentication
  on sshd, since these directly allowed the break-in.
