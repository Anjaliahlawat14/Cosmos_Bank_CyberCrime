# 4. Financial Fraud Tracing

Published figures are reconciled by the test suite; the transaction-level data
is simulated (see [00_case_facts_and_timeline.md](00_case_facts_and_timeline.md)).

## 4.1 ATM cash-out (`python src/atm_cashout_analyzer.py`)

| Item | Published | Simulation |
| --- | --- | --- |
| Overseas Visa withdrawals | about 12,000, INR 78 crore [S2, S3] | 12,000, INR 78.00 crore |
| Domestic RuPay withdrawals | 2,849, INR 2.5 crore [S2, S3] | 2,849, INR 2.50 crore |
| Total | 14,849, INR 805 million, 28 countries [S6] | 14,849, INR 80.50 crore, 28 countries |
| Dummy international cards | 450 [S3] | 450 never-issued PANs, 26.7 withdrawals each |
| Window | about 15:00-22:00 IST on 11 Aug [S18] | 15:00:07 to 21:59:09 |

What a tracer sees:

* **Geography:** simulated spread over 27 countries plus India, heaviest in
  Canada and Hong Kong (the only two countries named in reports besides
  India) [S3]. A single cloned card is seen in three or more countries within
  seven hours, which no genuine cardholder can do.
* **Time profile:** a sustained burst peaking around 16:00-17:00, tapering
  towards 22:00, versus a normal rate of about 27 approvals per hour.
* **Domestic leg:** 689 real customer cards cloned; 2,849 withdrawals spread
  over four cities matching the reported arrest locations (Kolhapur, Ajmer,
  Indore, Mumbai) [S11], although the cash-out cities themselves were not
  independently confirmed.
* **Mules and crews:** arrests focused on cash-out operators paid commission
  [S19, secondary]. Investigators correlate ATM terminal IDs, timestamps and
  CCTV to identify who stood at which machine [S11].

## 4.2 SWIFT leg (`python src/swift_analyzer.py`)

Three MT103 messages of USD 700,000, 650,000 and 650,000 (USD 2.0 million = INR
13.92 crore) in 13 minutes to one beneficiary (ALM Trading Limited, Hang Seng
Bank, Hong Kong, as named in media reports [S6, S7, S8]). Against the
simulated six-week baseline, every message is flagged on four counts:
beneficiary never seen, amount above the baseline maximum (z about 15-16),
maker and checker the same operator (four-eyes control defeated), and a new
corridor.

**Recovery:** INR 5.72 crore of INR 13.92 crore (41%) was frozen with Hong
Kong police assistance [S11, S13]. Playbook: (1) SWIFT recall message to the
beneficiary bank within hours, (2) police-to-police freeze request, (3) FIR
and message copies as evidence, (4) court order for repatriation.

## 4.3 Money balance

| Component | INR crore |
| --- | --- |
| ATM overseas | 78.00 |
| ATM India | 2.50 |
| SWIFT | 13.92 |
| **Total published loss** | **94.42** |
| Recovered (Hong Kong) | 5.72 |
| **Net loss (derived)** | **88.70** |

Figure: `outputs/fig_loss.png`; timeline: `outputs/fig_timeline.png`.

## 4.4 Card-fraud lessons in this case

* The cards were non-EMV magnetic-stripe cards in the affected population
  [S8], easy to clone from stolen data.
* The switch, not the card, was the point of failure: even a perfect clone
  would normally fail host checks. Reconciling switch approvals against
  host authorisations (R1) and velocity or geography rules would have
  limited the loss.

## 4.5 Caveats

* All per-transaction values, times, ATM IDs, country weights, latencies and
  SWIFT times are simulated; only the totals, counts, dates and the bank,
  beneficiary and conviction facts are real.
* Real investigations lack tidy orphan flags: logs may be incomplete or
  held by third parties, so treat these rules as design guidance.
