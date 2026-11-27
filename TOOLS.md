# Tools, Usage Commands and Justification

## A. Tools written for this project (offline-capable)

| Tool | Command | Why this approach |
| --- | --- | --- |
| `header_analyzer.py` | `python src/header_analyzer.py data/emails/*.eml --json out.json` | Stdlib `email` policy parser handles folded headers and MIME; scores identity mismatches, lookalikes, URLs and attachments together |
| `dns_auth_check.py` | `python src/dns_auth_check.py <domains> [--live]` | Grades SPF, DKIM and DMARC the way a receiver would; fixtures keep demos reproducible |
| `whois_lookup.py` | `python src/whois_lookup.py --pivot --as-of YYYY-MM-DD <domains>` | Domain age at first use, lookalike scoring and shared-infrastructure clustering |
| `ip_trace.py` | `python src/ip_trace.py data/emails/*.eml` | Relay IPs oldest-first, enriched with reputation data |
| `config_decoder.py` | `python src/config_decoder.py data/malware/config_blob.b64` | Single-byte XOR is brute-forced and validated by JSON parse |
| `ioc_extractor.py` | `python src/ioc_extractor.py` | Defanged JSON and CSV IOCs with ATT&CK mapping |
| `switch_analyzer.py` | `python src/switch_analyzer.py` | Reconciles switch approvals with host authorisations (orphans, latency, unknown cards, balance, velocity) |
| `atm_cashout_analyzer.py` | `python src/atm_cashout_analyzer.py --csv out.csv` | Geography, timing, card reuse and reconciliation with published totals |
| `swift_analyzer.py` | `python src/swift_analyzer.py` | Baseline-versus-anomaly checks on MT103 traffic, and a recovery playbook |
| `generate_sim_data.py` | `python scripts/generate_sim_data.py` | Deterministic synthetic data sized to published figures |
| YARA rules | `yara -r yara/shadow_switch_sim.yar <path>` | Standard, shareable detection format |

## B. Public tools for live (non-simulated) work

| Tool | Command or URL | Use and justification |
| --- | --- | --- |
| MXToolbox SuperTool | <https://mxtoolbox.com/SuperTool.aspx> (SPF, DKIM, DMARC, Header Analyzer) | Fast, trusted check of mail authentication; good for screenshots |
| `dig` | `dig +short TXT _dmarc.example.com` | Ground-truth DNS without a third party |
| `whois` | `whois example.com` | Registrar, creation date and name servers; young domains are a strong signal |
| VirusTotal | Web UI or `curl -H "x-apikey: $VT_KEY" https://www.virustotal.com/api/v3/files/<sha256>` | Multi-engine verdicts; look up by hash rather than uploading sensitive files |
| AbuseIPDB | `curl -G https://api.abuseipdb.com/api/v2/check -d ipAddress=<ip> -H "Key: $ABUSEIPDB_KEY"` | Crowd-sourced IP abuse reports |
| urlscan.io | Web UI | Loads a suspicious URL in a remote sandbox |
| `olevba` (oletools) | `olevba --decode suspicious.docm` | Static macro extraction without opening Office |
| CyberChef | "From Base64" then "XOR Brute Force" | Manual confirmation of the decoder |
| CAPE, Any.run, Hybrid Analysis | Web upload | Managed dynamic analysis |
| Wireshark / `tshark` | `tshark -r capture.pcap -Y "dns or tls"` | Confirm C2 beaconing intervals |
| SWIFT tools | Bank's SWIFT Alliance Access logs and recall messages (MT192, MT199) | Real-world recovery path |

## C. Safety rules for any live analysis

1. Isolated VM, snapshots, no personal credentials, no bridged network.
2. Defang indicators when sharing (`hxxps://bad[.]example`).
3. Never enter real data into phishing pages.
4. Report real phishing to the impersonated brand, the registrar abuse
   contact, <https://cybercrime.gov.in> (helpline 1930) and CERT-In.
