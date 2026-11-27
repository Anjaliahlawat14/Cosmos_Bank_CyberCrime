"""Shared helpers (stdlib only)."""
import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "data" / "fixtures"

SIM_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]  # RFC 5737


def load_fixture(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def classify_ip(ip):
    """Return a short class label for an IP string."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a in n for n in SIM_NETS):
        return "simulation (RFC 5737 documentation range)"
    if a.is_private:
        return "private (RFC 1918) - origin hidden behind NAT"
    if a.is_loopback or a.is_link_local or a.is_reserved:
        return "reserved/non-routable"
    return "public"


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def defang(s):
    return s.replace("http", "hxxp").replace(".", "[.]")


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def load_facts():
    return json.loads((ROOT / "data" / "published_facts.json").read_text(encoding="utf-8"))


def crore(inr):
    return f"INR {inr / 1e7:,.2f} crore"
