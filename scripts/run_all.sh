#!/usr/bin/env bash
# Regenerate simulated data and every analysis output (works fully offline).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/generate_sim_data.py
mkdir -p outputs
python3 src/header_analyzer.py data/emails/*.eml --json outputs/header_analysis.json > outputs/header_analysis.txt
python3 src/dns_auth_check.py cosmosbank.example novapay-systems.example novapay-support.example \
    novapay-systerns.example > outputs/dns_auth_check.txt
python3 src/whois_lookup.py --pivot --as-of 2018-06-12 novapay-systems.example novapay-support.example \
    novapay-systerns.example update-novapay.example > outputs/whois_lookup.txt
python3 src/ip_trace.py data/emails/*.eml > outputs/ip_trace.txt
python3 src/config_decoder.py data/malware/config_blob.b64 --out data/malware/config_decoded.json > outputs/config_decoder.txt
python3 src/ioc_extractor.py > outputs/ioc_extractor.txt
python3 src/switch_analyzer.py --json outputs/switch_findings.json > outputs/switch_analyzer.txt
python3 src/atm_cashout_analyzer.py --csv outputs/cashout_by_country.csv > outputs/atm_cashout_analyzer.txt
python3 src/swift_analyzer.py > outputs/swift_analyzer.txt
python3 scripts/make_figures.py
python3 scripts/render_terminal.py
echo "All analyses complete. See outputs/ and screenshots/."
