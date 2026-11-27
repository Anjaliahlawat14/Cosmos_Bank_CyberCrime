#!/usr/bin/env python3
"""Forensic analysis of .eml files: headers, auth results, URLs, attachments.

Usage:  python src/header_analyzer.py data/emails/*.eml [--json out.json]
"""
import argparse
import email
import hashlib
import json
import re
import sys
from email import policy
from email.utils import parseaddr
from urllib.parse import urlparse

from common import IP_RE, classify_ip, defang, levenshtein

BRAND_DOMAINS = ["cosmosbank.example", "novapay-systems.example"]
BRAND_WORDS = ["cosmos", "novapay", "chief information officer", "cio"]
BRAND_KEYS = ["cosmos", "novapay"]
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "bit.ly-sim.example")
MACRO_EXT = (".docm", ".xlsm", ".pptm", ".js", ".vbs", ".iso", ".lnk", ".hta", ".exe", ".msi", ".scr")
URGENCY = ["urgent", "immediately", "within 24 hours", "suspend", "freeze", "today",
           "final reminder", "verify now", "expired", "dispute within"]
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)


def domain_of(addr):
    return parseaddr(addr)[1].rpartition("@")[2].lower()


def auth_results(msg):
    ar = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    out = {}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", ar)
        out[k] = m.group(1).lower() if m else "absent"
    return out, ar


def received_chain(msg):
    hops = []
    for r in msg.get_all("Received", []):
        flat = " ".join(str(r).split())
        ips = IP_RE.findall(flat)
        hops.append({"raw": flat, "ips": ips})
    return list(reversed(hops))  # oldest first


def analyse(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    frm = str(msg.get("From", ""))
    fd = domain_of(frm)
    rp = domain_of(str(msg.get("Return-Path", "")))
    rt = domain_of(str(msg.get("Reply-To", ""))) if msg.get("Reply-To") else ""
    auth, ar_raw = auth_results(msg)
    body = msg.get_body(preferencelist=("plain", "html"))
    text = body.get_content() if body else ""
    urls = URL_RE.findall(text)
    atts = []
    for part in msg.iter_attachments():
        data = part.get_payload(decode=True) or b""
        atts.append({"filename": part.get_filename(), "bytes": len(data),
                     "sha256": hashlib.sha256(data).hexdigest(),
                     "content_type": part.get_content_type()})

    findings, score = [], 0

    def flag(pts, msg_):
        nonlocal score
        score += pts
        findings.append(f"[+{pts}] {msg_}")

    if auth["spf"] not in ("pass",):
        flag(15, f"SPF {auth['spf']}")
    if auth["dkim"] != "pass":
        flag(10, f"DKIM {auth['dkim']}")
    if auth["dmarc"] != "pass":
        flag(20, f"DMARC {auth['dmarc']}")
    if rp and rp != fd:
        flag(10, f"Return-Path domain ({rp}) differs from From domain ({fd})")
    if rt and rt != fd:
        flag(15, f"Reply-To domain ({rt}) differs from From domain ({fd})")
    if fd not in BRAND_DOMAINS:
        for bd in BRAND_DOMAINS:
            d = levenshtein(fd, bd)
            if d <= 4 or fd.startswith("xn--"):
                flag(25, f"Lookalike of {bd} (edit distance {d})")
            elif bd.split(".")[0] in fd:
                flag(25, f"Sender domain embeds brand name {bd.split('.')[0]!r} (combosquat)")
            elif any(k in fd.split(".")[0] for k in BRAND_KEYS) and fd.split(".")[0].split("-")[0] == bd.split(".")[0].split("-")[0]:
                flag(25, f"Sender domain shares brand keyword with {bd}")
    disp = parseaddr(frm)[0].lower()
    if any(w in disp for w in BRAND_WORDS) and fd not in BRAND_DOMAINS:
        flag(10, "Brand name in display name but sender domain is not the brand's")
    for u in urls:
        h = (urlparse(u).hostname or "").lower()
        if h.startswith("xn--"):
            flag(20, f"Punycode/homograph host in URL: {defang(h)}")
        if any(h.endswith(s) for s in SHORTENERS):
            flag(10, f"URL shortener: {defang(h)}")
        if h and h not in BRAND_DOMAINS and any(b in h for b in BRAND_KEYS):
            flag(10, f"Brand-like host not owned by brand: {defang(h)}")
        if u.startswith("http://"):
            flag(5, "Unencrypted http:// link")
    low = (str(msg.get("Subject", "")) + " " + text).lower()
    hits = [w for w in URGENCY if w in low]
    if hits:
        flag(min(5 * len(hits), 15), f"Urgency/pressure language: {', '.join(sorted(set(hits))[:5])}")
    for a in atts:
        if a["filename"] and a["filename"].lower().endswith(MACRO_EXT):
            flag(25, f"Macro-capable/executable attachment: {a['filename']}")
    if re.search(r"(otp|cvv|password|credentials|username)\b", text.lower()):
        flag(15, "Requests sensitive credentials (password/credentials/OTP)")
    if re.search(r"remote (support|access)", low):
        flag(10, "Asks target to install remote-access software")
    if "DMARC policy" in str(msg.get("X-Spam-Status", "")):
        findings.append("[info] Gateway delivered the message despite DMARC failure (domain policy is monitor-only)")

    chain = received_chain(msg)
    verdict = ("MALICIOUS" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW RISK")
    return {"file": str(path), "from": frm, "from_domain": fd, "return_path_domain": rp,
            "reply_to_domain": rt, "subject": str(msg.get("Subject", "")),
            "authentication": auth,
            "relay_chain": [{"hop": i + 1, "ips": h["ips"],
                             "ip_class": [classify_ip(i_) for i_ in h["ips"]]} for i, h in enumerate(chain)],
            "urls_defanged": [defang(u) for u in urls], "attachments": atts,
            "risk_score": score, "verdict": verdict, "findings": findings}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    results = [analyse(f) for f in a.files]
    for r in results:
        print("=" * 72)
        print(f"{r['file']}\n  From: {r['from']}\n  Subject: {r['subject']}")
        print(f"  Auth: SPF={r['authentication']['spf']} DKIM={r['authentication']['dkim']} "
              f"DMARC={r['authentication']['dmarc']}")
        for h in r["relay_chain"]:
            print(f"  Hop {h['hop']}: {h['ips']} {h['ip_class']}")
        for u in r["urls_defanged"]:
            print(f"  URL: {u}")
        for at in r["attachments"]:
            print(f"  ATTACHMENT: {at['filename']} sha256={at['sha256']}")
        for f in r["findings"]:
            print("   ", f)
        print(f"  RISK SCORE: {r['risk_score']}  ->  {r['verdict']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
