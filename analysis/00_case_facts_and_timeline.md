# 0. The Case: Verified Facts and Timeline

The **Cosmos Co-operative Bank** attack (Pune, August 2018) was among the
largest bank cyber-heists in India. This page separates what is publicly
reported (with source ids from [SOURCES.md](SOURCES.md)) from what this
project simulates.

## 0.1 What the public record says

* **Loss:** INR 94.42 crore (about USD 13.5 million), taken in two moves: ATM
  cash-out and a SWIFT transfer [S2, S5, S8].
* **Method:** malware on the bank's payment *switch* (the component that
  relays card authorisations between ATM networks and the core banking
  system). The attackers created a proxy or parallel switch that approved
  transactions itself. The bank said the core banking system was not
  attacked and customer accounts were not touched; the loss was the bank's
  own money [S1, S2, S3, S7].
* **ATM cash-out (Saturday 11 Aug):** about 12,000 Visa transactions overseas
  worth about INR 78 crore, using 450 dummy international debit cards, plus
  2,849 RuPay transactions in India worth about INR 2.5 crore; 14,849
  transactions and INR 805 million in 28 countries per Krebs, in a window of
  roughly 15:00 to 22:00 local time [S2, S3, S6, S18].
* **SWIFT (Monday 13 Aug):** three MT103 messages to an account of ALM
  Trading Limited at Hang Seng Bank in Hong Kong, about USD 2 million or INR
  13.92 crore [S3, S6, S7, S8].
* **Detection:** Visa and RuPay detected the anomaly and informed the RBI per
  the bank; the bank saw repeated ATM transactions for nearly two hours and
  shut down its Visa and RuPay debit systems, then servers, net banking and
  mobile services [S1, S3, S4]. An FBI confidential alert about an imminent
  "unlimited" ATM cash-out had gone to US banks on Friday 10 Aug [S6, S7].
* **Investigation:** FIR at Chatushringi police station, Pune; a Maharashtra
  Special Investigation Team led by a Deputy Commissioner (EOW and cyber
  cell); NPCI said its systems were secure and the malware was within the
  bank's own IT environment [S2, S4, S5].
* **Outcome:** 18 people were arrested (from Kolhapur, Ajmer, Indore and
  Mumbai); Hong Kong police helped freeze funds; INR 5.72 crore of the INR
  13.92 crore SWIFT amount was recovered; on 22 April 2023 a Pune court
  convicted 11 accused (9 sentenced to 4 years, 2 to 3 years) [S11, S12, S13].
* **Attribution:** private researchers attribute the operation to the Lazarus
  Group; the entry vector was never publicly confirmed (see
  [SOURCES.md](SOURCES.md) for the conflicts) [S8, S9, S10].

## 0.2 Timeline

| Date (2018 unless noted) | Event | Source |
| --- | --- | --- |
| Earlier in 2018 | Initial compromise and lateral movement (inferred, not confirmed) | S8, S9 |
| Fri 10 Aug | FBI confidential alert to US banks about a coming "unlimited" ATM cash-out | S6, S7 |
| Sat 11 Aug, about 15:00-22:00 IST | ATM cash-out: 14,849 transactions in 28 countries | S6, S18 |
| Sat 11 Aug | Bank notices repeated transactions, shuts debit-card payment systems | S4 |
| Sun 12 Aug | Krebs publishes the FBI alert, later linked to Cosmos | S6 |
| Mon 13 Aug | Three SWIFT MT103s to Hong Kong, about USD 2 million | S6, S8 |
| 13-14 Aug | FIR lodged; bank halts servers, net banking and mobile | S1, S2, S3 |
| 15 Aug | NPCI says the malware attack was within the bank's IT environment | S4 |
| 17 Aug | Maharashtra forms a Special Investigation Team | S5 |
| 27-29 Aug | Securonix and press attribute the attack to Lazarus | S8, S9 |
| Dec 2018 | 1,700-page chargesheet against nine accused; two supplementary chargesheets against nine more | S11, S20 |
| 31 Dec 2019 | RBI issues cyber-security framework for urban co-operative banks and controls for third-party ATM switch providers | S15, S16 |
| Feb 2021 | US DOJ unseals indictment of three North Korean hackers; references ATM cash-out laundering for a bank in India in 2018 | S14 |
| 22 Apr 2023 | Pune court convicts 11 accused | S11, S12 |

## 0.3 What this project simulates

Public reporting gives totals, dates and the attack's shape but **no logs,
samples or indicators**. The repository therefore reconstructs *plausible*
artefacts, sized to the published figures, so the analysis methods can be
demonstrated and tested:

| Layer | Real (sourced) | Simulated (invented) |
| --- | --- | --- |
| Narrative, timeline, legal outcome | Yes | No |
| Transaction counts and INR totals | Yes (reconciled by a test) | Per-transaction amounts, times, ATM IDs, country split |
| Entry vector | Unconfirmed in sources | Three spear-phishing e-mails modelling the hypothesis |
| Malware | Behaviour described by Securonix | Sandbox report, config blob, hashes, IOCs |
| SWIFT | Count, destination, amount | Message times, baseline traffic, operator IDs |
| Names | Cosmos Bank, ALM Trading Limited (as named in media) | Vendor "NovaPay Systems", all domains (`.example`), BINs, PANs |
