#!/usr/bin/env python3
"""Fail CI if required repository files/directories are missing."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = [
    "README.md", "AUTHORSHIP.md", "SETUP.md", "TOOLS.md", "LICENSE", "requirements.txt",
    ".markdownlint.json", ".github/workflows/ci.yml",
    "src/header_analyzer.py", "src/dns_auth_check.py", "src/whois_lookup.py", "src/ip_trace.py",
    "src/config_decoder.py", "src/ioc_extractor.py", "src/switch_analyzer.py",
    "src/atm_cashout_analyzer.py", "src/swift_analyzer.py",
    "scripts/generate_sim_data.py", "scripts/run_all.sh",
    "data/published_facts.json", "data/emails", "data/switch/switch_log.csv", "data/switch/cbs_log.csv",
    "data/switch/swift_log.csv", "data/malware/iocs.json", "data/malware/sandbox_report_sim.json",
    "data/malware/config_blob.b64", "data/fixtures",
    "analysis/00_case_facts_and_timeline.md", "analysis/01_legal_mapping.md", "analysis/02_phishing_spoofing.md",
    "analysis/03_malware_switch_analysis.md", "analysis/04_financial_fraud_tracing.md", "analysis/SOURCES.md",
    "report/Cosmos_Bank_Case_Report.docx", "screenshots/README.md", "yara/shadow_switch_sim.yar",
    "outputs", "tests",
]


def main():
    missing = [p for p in REQUIRED if not (ROOT / p).exists()]
    emls = list((ROOT / "data/emails").glob("*.eml"))
    if len(emls) < 3:
        missing.append("data/emails/*.eml (need at least 3 samples)")
    shots = list((ROOT / "screenshots").glob("*.png"))
    if not shots:
        missing.append("screenshots/*.png (need at least one tool capture)")
    if missing:
        print("Missing required items:")
        for m in missing:
            print("  -", m)
        return 1
    print(f"Directory check passed ({len(REQUIRED)} required paths, {len(emls)} emails, {len(shots)} screenshots).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
