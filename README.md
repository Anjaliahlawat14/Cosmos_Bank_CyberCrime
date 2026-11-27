# Cosmos Bank Cyber Attack (Pune, 2018): A Legal-Technical Case Study

Assignment 2, Unit 2: *Types of Cyber Crimes*. A case-based investigation of
the August 2018 attack on **Cosmos Co-operative Bank**: a payment-switch
compromise, a 28-country ATM cash-out and a SWIFT transfer to Hong Kong,
totalling INR 94.42 crore (about USD 13.5 million).

Because public reporting gives **totals, dates and outcomes but no logs or
samples**, the project is a *hybrid*: the narrative, timeline, legal analysis
and outcomes are real and sourced; the technical artefacts are simulated and
sized to the published figures, and a test checks that they reconcile.

> **Safety and ethics.** No functional malware is included. Simulated
> domains use the reserved `.example` TLD, IPs use RFC 5737 ranges, the
> switch vendor is fictional. The real entry vector was never confirmed, so
> the phishing module is a labelled hypothesis, not a finding.

## Quick start

```bash
git clone <your-repo-url> && cd cosmos-bank-case
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
bash scripts/run_all.sh          # regenerate data, outputs, figures, captures
python -m pytest -q tests        # 7 tests incl. reconciliation to published facts
python scripts/check_structure.py
```

See [SETUP.md](SETUP.md), [TOOLS.md](TOOLS.md) and
[analysis/SOURCES.md](analysis/SOURCES.md) (every real claim, with source and
reliability, plus a table of conflicts between sources).

## Real versus simulated

| Real (sourced) | Simulated (invented, clearly labelled) |
| --- | --- |
| Timeline, loss figures, counts, 450 dummy cards, 28 countries | Per-transaction amounts, times, ATM IDs, country split |
| FIR, SIT, 18 arrests, INR 5.72 crore recovered, 11 convictions (2023) | Three spear-phishing e-mails, vendor "NovaPay Systems" |
| Securonix technical description, Lazarus attribution (private research) | Sandbox report, config blob, hashes, IOCs |
| RBI circulars (Dec 2019), DOJ release (2021) | Switch, CBS and SWIFT logs, DNS/WHOIS/threat-intel fixtures |

## Headline results

| Area | Result |
| --- | --- |
| Reconciliation | Simulation matches published 14,849 ATM transactions, INR 80.5 crore ATM, INR 13.92 crore SWIFT, INR 94.42 crore total |
| Detection | "Orphan approval" rule (switch approved, issuer host never saw it) flags all 14,849 with zero false positives; alarm 24 s after the first |
| Phishing model | 3 lures all flagged; one passes SPF, DKIM and DMARC; bank's own domain spoofable (`p=none`) |
| Infrastructure | Phishing and C2 domains share registrar, nameserver pair and registrant e-mail |
| Malware | Proxy-switch behaviour modelled; XOR key `0x6C` recovered; 21 IOCs; 10 ATT&CK techniques |
| SWIFT | 3 MT103s in 13 minutes to a new beneficiary; INR 5.72 crore (41%) recovered |
| Outcome | Convicted operatives (9 x 4 years, 2 x 3 years); organisers abroad not tried in India |

## Repository layout

```text
cosmos-bank-case/
  README.md  SETUP.md  TOOLS.md  AUTHORSHIP.md  LICENSE
  report/        Cosmos_Bank_Case_Report.docx / .pdf   (final report)
  analysis/      00 facts+timeline, 01 legal, 02 phishing, 03 malware/switch,
                 04 fraud tracing, SOURCES
  src/           analysis tools (stdlib only)
  scripts/       data generator, figures, captures, run_all, structure check
  data/
    published_facts.json   figures used for reconciliation (with source ids)
    emails/ fixtures/ malware/ switch/    simulated artefacts
  outputs/       tool output and figures
  screenshots/   terminal captures (+ checklist for third-party tool captures)
  yara/  tests/  .github/workflows/ci.yml
```

## Mapping to the assignment

| Sub-problem | Where |
| --- | --- |
| Case selection, decomposition, legal mapping | `analysis/00`, `01`, report s.2 and s.5 |
| Phishing and spoofing analysis | `analysis/02`, `src/header_analyzer.py`, `dns_auth_check.py`, `whois_lookup.py`, `ip_trace.py` |
| Malware payload analysis | `analysis/03`, `src/config_decoder.py`, `ioc_extractor.py`, `switch_analyzer.py`, `yara/` |
| Financial fraud simulation and tracing | `analysis/04`, `src/atm_cashout_analyzer.py`, `swift_analyzer.py` |
| Legal and ethical report | `report/Cosmos_Bank_Case_Report.docx` |

## CI

GitHub Actions runs markdown lint, `scripts/check_structure.py`, flake8,
pytest and the full offline pipeline.

## Authorship

See [AUTHORSHIP.md](AUTHORSHIP.md); complete it before submission.
