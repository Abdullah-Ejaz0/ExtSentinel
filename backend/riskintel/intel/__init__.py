"""Threat intelligence for the domains an extension talks to.

    domains.py     host -> registrable domain; allowlist / blocklist files
    cache.py       on-disk cache of lookups and the per-audit lookup budget
    rdap.py        domain registration date (domain age)
    reputation.py  reputation providers: local blocklist, Google Safe Browsing, VirusTotal
    findings.py    intel facts -> findings the scorer understands (all thresholds here)
    checker.py     runs the above for one extension's endpoints
"""
