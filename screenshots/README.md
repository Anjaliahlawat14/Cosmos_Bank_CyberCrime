# Screenshots

## Included (generated from this repository's tools)

| File | Shows |
| --- | --- |
| `01_header_analyzer.png` | Header, authentication and attachment analysis of the macro lure |
| `02_dns_auth_check.png` | SPF, DKIM and DMARC posture: bank, genuine vendor, lookalikes |
| `03_whois_pivot.png` | WHOIS age at first use and infrastructure pivots |
| `04_config_decoder.png` | XOR key recovery and decoded shadow-switch configuration |
| `05_switch_analyzer.png` | Orphan approvals, latency, unknown cards, alarm timing |
| `06_atm_cashout.png` | ATM cash-out profile and reconciliation with published figures |
| `07_swift_analyzer.png` | Anomalous MT103 messages and recovery plan |

These are terminal-style renders of real script output
(`scripts/render_terminal.py`).

## To add before submission (third-party captures)

Simulated domains and IPs cannot be looked up publicly, so capture these
against real, safe inputs and save them here:

1. **MXToolbox SuperTool**: SPF Lookup, DMARC Lookup and Email Header Analyzer
   on a header from your own mailbox (`10_mxtoolbox_*.png`).
2. **VirusTotal**: the harmless EICAR test file hash or a well-known public
   phishing URL from an open feed (`11_virustotal_*.png`).
3. **AbuseIPDB**: a public IP listed in a documented abuse example
   (`12_abuseipdb_*.png`).
4. **WHOIS**: a real recently registered domain from a public takedown report
   (`13_whois_*.png`).

Never upload real victim data or live malware to public services.
