#!/usr/bin/env python3
"""Check SPF / DKIM / DMARC posture of domains.

Offline (default, uses data/fixtures/dns_fixtures.json):
    python src/dns_auth_check.py bharatunionbank.example bharatunlonbank.example
Live (needs `pip install dnspython` and network):
    python src/dns_auth_check.py --live example.com --selector s1
"""
import argparse
import base64
import sys

from common import load_fixture


def live_txt(name):
    import dns.resolver  # imported lazily so offline mode needs no dependency
    try:
        return ["".join(s.decode() for s in r.strings) for r in dns.resolver.resolve(name, "TXT")]
    except Exception:
        return []


def get_records(domain, live, selectors):
    if live:
        spf = next((t for t in live_txt(domain) if t.startswith("v=spf1")), None)
        dm = next((t for t in live_txt("_dmarc." + domain) if t.startswith("v=DMARC1")), None)
        dk = {s: next((t for t in live_txt(f"{s}._domainkey.{domain}") if "p=" in t), None) for s in selectors}
        return {"spf": spf, "dmarc": dm, "dkim": {k: v for k, v in dk.items() if v}}
    fx = load_fixture("dns_fixtures.json")
    return fx.get(domain, {"spf": None, "dmarc": None, "dkim": {}})


def grade(rec):
    notes, pts = [], 0
    spf = rec.get("spf")
    if not spf:
        notes.append("No SPF record: anyone can claim to send as this domain")
    else:
        if spf.rstrip().endswith("-all"):
            pts += 35
        elif spf.rstrip().endswith("~all"):
            pts += 20
            notes.append("SPF ends in ~all (softfail): spoofed mail is often still delivered")
        else:
            notes.append("SPF permits everyone (+all/?all) - effectively no protection")
    dm = rec.get("dmarc")
    if not dm:
        notes.append("No DMARC record: receivers have no policy to enforce")
    else:
        p = next((x.split("=")[1].strip() for x in dm.split(";") if x.strip().startswith("p=")), "none")
        pts += {"reject": 40, "quarantine": 30, "none": 5}.get(p, 0)
        if p == "none":
            notes.append("DMARC p=none is monitor-only: no spoofing protection")
        if "rua=" not in dm:
            notes.append("DMARC has no rua= reporting address")
    dk = rec.get("dkim") or {}
    if not dk:
        notes.append("No DKIM key found for tested selector(s)")
    for sel, val in dk.items():
        try:
            p = val.split("p=")[1].split(";")[0].strip()
            bits = len(base64.b64decode(p + "=" * (-len(p) % 4))) * 8
        except Exception:
            bits = 0
        pts += 25 if bits >= 1900 else 10
        notes.append(f"DKIM selector {sel}: ~{bits}-bit key" + (" (weak, <2048)" if bits < 1900 else ""))
    return pts, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("domains", nargs="+")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--selector", action="append", default=["s1", "default", "selector1"])
    a = ap.parse_args(argv)
    for d in a.domains:
        rec = get_records(d, a.live, a.selector)
        pts, notes = grade(rec)
        print(f"\n== {d}   posture score {pts}/100")
        print("  SPF  :", rec.get("spf"))
        print("  DMARC:", rec.get("dmarc"))
        print("  DKIM :", list((rec.get("dkim") or {}).keys()) or None)
        for n in notes:
            print("   -", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
