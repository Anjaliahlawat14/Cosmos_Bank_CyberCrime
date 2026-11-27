# Setup Instructions

## Requirements

* Python 3.10 or newer (tested on 3.12)
* Optional: Node.js (only for markdown lint locally), `git`

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

The core tools use only the standard library. `dnspython` is needed only for
`--live` DNS checks; `matplotlib` and `Pillow` for figures and captures;
`yara-python` only to test the YARA rule.

## Run everything

```bash
bash scripts/run_all.sh
```

This regenerates the simulated data (deterministic seed), runs every tool,
saves output to `outputs/`, and renders figures and terminal captures.

## Run individual tools

```bash
python src/header_analyzer.py data/emails/*.eml
python src/dns_auth_check.py cosmosbank.example novapay-support.example
python src/whois_lookup.py --pivot --as-of 2018-06-12 novapay-support.example update-novapay.example
python src/ip_trace.py data/emails/*.eml
python src/config_decoder.py data/malware/config_blob.b64
python src/ioc_extractor.py
python src/switch_analyzer.py
python src/atm_cashout_analyzer.py --csv outputs/cashout_by_country.csv
python src/swift_analyzer.py
```

## Live mode (optional)

```bash
python src/dns_auth_check.py --live example.com --selector google
python src/whois_lookup.py --live example.com
ABUSEIPDB_KEY=<your-key> python src/ip_trace.py --live <eml files>
```

Live mode needs network access. The simulated domains do not exist publicly.

## Tests and checks

```bash
python -m pytest -q tests
flake8 --select=E9,F --max-line-length 250 src scripts tests
python scripts/check_structure.py
npx markdownlint-cli2 "**/*.md" "#node_modules"
```

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `ModuleNotFoundError: dns` | `pip install dnspython` (only for `--live`) |
| Captures use a default font | `apt install fonts-dejavu-core` |
| `check_structure.py` reports missing screenshots | `python scripts/render_terminal.py` |
