#!/usr/bin/env python3
"""Build defanged IOC files (JSON + CSV) mapped to MITRE ATT&CK from the
SIMULATED sandbox report, decoded config and phishing analysis.

    python src/ioc_extractor.py
"""
import base64
import csv
import json
import sys

from common import ROOT, defang
from config_decoder import brute_force

ATTACK = {
    "T1566.001": "Spearphishing attachment (hypothesised initial access)",
    "T1204.002": "User execution: malicious file",
    "T1059.001": "PowerShell",
    "T1547.001": "Persistence via registry / service autostart",
    "T1071.001": "C2 over HTTPS",
    "T1078": "Valid accounts (lateral movement with stolen admin credentials)",
    "T1021.002": "SMB / admin shares",
    "T1565.002": "Transmitted data manipulation (forged ISO 8583 replies)",
    "T1070.001": "Indicator removal: clear logs (typical of the suspected actor)",
    "T1657": "Financial theft (ATM cash-out and SWIFT)",
}


def main():
    rep = json.loads((ROOT / "data/malware/sandbox_report_sim.json").read_text())
    _, cfg = brute_force(base64.b64decode((ROOT / "data/malware/config_blob.b64").read_text().strip()))
    iocs = []

    def add(t, v, ctx):
        iocs.append({"type": t, "value": v, "defanged": defang(v) if t in ("domain", "ip", "url") else v, "context": ctx})

    add("sha256", rep["sample"]["sha256"], "Phishing attachment " + rep["sample"]["name"])
    for fe in rep["file_events"]:
        if "sha256" in fe:
            add("sha256", fe["sha256"], "Dropped: " + fe["path"])
        add("filepath", fe["path"], fe.get("note", "File created by sample"))
    for r in rep["registry_events"]:
        add("registry", r["key"], "Persistence: " + r["value"])
    add("mutex", cfg["mutex"], "Mutex from decoded config")
    for c in cfg["c2"]:
        add("url", c, "C2 endpoint from decoded config")
    for ne in rep["network_events"]:
        if ne["proto"] == "dns":
            add("domain", ne["query"], "C2 domain resolved")
            add("ip", ne["answer"], "C2 IP")
    add("user_agent", cfg["user_agent"], "Hard-coded UA string")
    for dom in ("novapay-support.example", "novapay-systerns.example"):
        add("domain", dom, "Phishing infrastructure (see phishing analysis)")
    for ip in ("203.0.113.77", "203.0.113.45", "198.51.100.200"):
        add("ip", ip, "Mail-sending / hosting infrastructure")
    seen, uniq = set(), []
    for i in iocs:
        k = (i["type"], i["value"])
        if k not in seen:
            seen.add(k)
            uniq.append(i)
    (ROOT / "data/malware/iocs.json").write_text(json.dumps({"campaign": cfg["campaign"], "iocs": uniq, "mitre_attack": ATTACK}, indent=2))
    with (ROOT / "data/malware/iocs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["type", "value", "defanged", "context"])
        w.writeheader()
        w.writerows(uniq)
    by = {}
    for i in uniq:
        by[i["type"]] = by.get(i["type"], 0) + 1
    print(f"[+] {len(uniq)} IOCs written to data/malware/iocs.json and iocs.csv")
    print("   ", by)
    print(f"[+] {len(ATTACK)} ATT&CK techniques mapped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
