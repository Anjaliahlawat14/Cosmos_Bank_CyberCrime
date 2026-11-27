#!/usr/bin/env python3
"""WHOIS lookup, domain-age scoring, lookalike detection and infra pivoting.

Offline (default):  python src/whois_lookup.py --pivot bharatunionbank-secure.example ...
Live (port 43):     python src/whois_lookup.py --live example.com
"""
import argparse
import re
import socket
import sys
from collections import defaultdict
from datetime import date

from common import levenshtein, load_fixture

BRANDS = ["cosmosbank.example", "novapay-systems.example"]
CONFUSABLES = {"l": "i", "1": "l", "0": "o", "rn": "m", "vv": "w", "I": "l"}
TODAY = date(2018, 8, 20)  # default analysis date: a week after the incident


def live_whois(domain):
    def q(server, name):
        with socket.create_connection((server, 43), timeout=10) as s:
            s.sendall((name + "\r\n").encode())
            buf = b""
            while chunk := s.recv(4096):
                buf += chunk
        return buf.decode(errors="replace")
    raw = q("whois.iana.org", domain)
    m = re.search(r"whois:\s+(\S+)", raw)
    return q(m.group(1), domain) if m else raw


def lookalike(domain):
    reasons = []
    if domain.startswith("xn--") or any(ord(c) > 127 for c in domain):
        reasons.append("IDN/punycode label (possible homograph)")
    for b in BRANDS:
        d = levenshtein(domain, b)
        if 0 < d <= 4:
            reasons.append(f"edit distance {d} from {b}")
    stem = domain.split(".")[0]
    if domain not in BRANDS and any(k in stem for k in ("novapay", "cosmos")):
        reasons.append("contains brand keyword on a domain the brand does not own")
    return reasons


def age_days(rec, as_of=None):
    y, m, d = map(int, rec["created"].split("-"))
    return ((as_of or TODAY) - date(y, m, d)).days


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--pivot", action="store_true", help="cluster domains by shared infrastructure")
    ap.add_argument("--as-of", help="YYYY-MM-DD: compute domain age at this date (e.g. date of first use)")
    a = ap.parse_args(argv)
    fx = {} if a.live else load_fixture("whois_fixtures.json")
    as_of = date.fromisoformat(a.as_of) if a.as_of else None
    recs = {}
    for d in a.domains:
        if a.live:
            print(live_whois(d))
            continue
        r = fx.get(d)
        if not r:
            print(f"\n== {d}: no record in fixtures")
            continue
        recs[d] = r
        age = age_days(r, as_of)
        print(f"\n== {d}\n  registrar : {r['registrar']}\n  created   : {r['created']} (age {age} days)"
              f"\n  nameserver: {', '.join(r['nameservers'])}\n  registrant: {r['registrant']} <{r['registrant_email']}>"
              f"\n  abuse     : {r['abuse_contact']}")
        flags = lookalike(d)
        if age < 30:
            flags.append(f"newly registered ({age} days old)")
        if "REDACTED" in r["registrant"]:
            flags.append("registrant hidden behind privacy proxy")
        for f in flags:
            print("   !", f)
    if a.pivot and recs:
        for field, key in (("nameserver", lambda r: tuple(r["nameservers"])),
                           ("registrant e-mail", lambda r: r["registrant_email"]),
                           ("registrar", lambda r: r["registrar"])):
            groups = defaultdict(list)
            for d, r in recs.items():
                groups[key(r)].append(d)
            for k, v in groups.items():
                if len(v) > 1:
                    print(f"\n[PIVOT] shared {field} {k}:\n   " + "\n   ".join(v))
    return 0


if __name__ == "__main__":
    sys.exit(main())
