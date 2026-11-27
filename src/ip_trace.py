#!/usr/bin/env python3
"""Trace sender IPs from Received headers and enrich with reputation data.

Offline fixtures by default. Live AbuseIPDB lookups if env ABUSEIPDB_KEY is set
and --live is passed (requires network).
    python src/ip_trace.py data/emails/*.eml
"""
import argparse
import email
import json
import os
import sys
import urllib.request
from email import policy

from common import IP_RE, classify_ip, load_fixture


def relay_ips(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    seen = []
    for r in reversed(msg.get_all("Received", [])):  # oldest first
        for ip in IP_RE.findall(" ".join(str(r).split())):
            if ip not in seen:
                seen.append(ip)
    return seen


def abuseipdb(ip, key):
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
        headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        d = json.load(r)["data"]
    return {"abuse_confidence": d["abuseConfidenceScore"], "reports": d["totalReports"],
            "isp": d.get("isp"), "country": d.get("countryCode"), "usage": d.get("usageType"),
            "asn": "n/a", "categories": []}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--live", action="store_true")
    a = ap.parse_args(argv)
    fx = load_fixture("threat_intel_fixtures.json")["ips"]
    key = os.environ.get("ABUSEIPDB_KEY")
    agg = {}
    for f in a.files:
        for ip in relay_ips(f):
            agg.setdefault(ip, []).append(os.path.basename(f))
    print(f"{'IP':<16}{'CLASS':<46}{'ABUSE%':<8}{'ASN':<9}{'ISP':<24}SEEN IN")
    for ip, files in sorted(agg.items(), key=lambda kv: -len(kv[1])):
        info = (abuseipdb(ip, key) if a.live and key else fx.get(ip)) or {}
        print(f"{ip:<16}{classify_ip(ip)[:44]:<46}{str(info.get('abuse_confidence', '-')):<8}"
              f"{info.get('asn', '-'):<9}{str(info.get('isp', '-'))[:22]:<24}{len(files)} mail(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
