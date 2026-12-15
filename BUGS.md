# BUGS.md – Task 4

Bugs fixed in `sec_utils.py`. Each fix was committed separately with a message
starting with "Fix:" together with a failing-then-passing test.

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|----------|-----------------|-------------------|-----|----------------|
| 1 | parse_syslog_ts | Raises a traceback for "Nov  8 02:10:03" (padded one-digit day) | `text.split(" ")` splits on a single space, so two spaces produce an empty string and the unpacking `mon, day, hms = ...` fails | `text.split()` (no argument) collapses any run of whitespace | VS Code debugger / running `parse_syslog_ts("Nov 8 02:10:03", 2026)` produced a traceback |
| 2 | is_private_ip | Returns True for 100.64.0.1 (should be False) | `ip.startswith("10")` matches any IP beginning with "10", including 100.64.0.1 | Check the first octet `a == 10` exactly (RFC 1918 10.0.0.0/8) | Tested `is_private_ip("100.64.0.1")` and compared with the documented result |
| 3 | defang | Only the first dot is replaced, e.g. "a.b.example" stays "a.b.example" | `replace(".", "[.]", 1)` limits replacement to one dot | Replace every dot: `replace(".", "[.]")` | Check-yourself expected `203[.]0[.]113[.]45` but only one dot was defanged |
| 4 | shannon_entropy | Returns the wrong value (not in bits), e.g. 'ab' should be 1.0 | Uses `math.log10` instead of `math.log2` | Use `math.log2` | Compared `shannon_entropy("ab")` and `shannon_entropy("abcd")` with the documented 1.0 / 2.0 |
| 5 | roundup | Rounds to nearest instead of always rounding up, e.g. 4.02 -> 4.0 | Uses Python's `round(x, 1)` (banker's / nearest rounding) | Scale by 10, snap near-integers, then `math.ceil` | Compared with the FIRST.org CVSS calculator; 4.02 must be 4.1 and 7.51 must be 7.6 |
| 6 | cvss_severity | Rates 9.0 as High instead of Critical | `score <= 9.0` returns "High", so 9.0 is classed as High | Use `score < 9.0` for High so 9.0–10.0 is Critical | `cvss_severity(9.0)` must return "Critical" per CVSS v3.1 |
