# Sources and Reliability Notes

Every real-world statement in this project traces to one of these sources.
Simulated artefacts are never presented as evidence. Reliability: **A** =
primary/official or the original reporter, **B** = established media or
security-vendor research, **C** = secondary or aggregator (used only for
corroboration or flagged where used).

| ID | Source | Rel. | Used for |
| --- | --- | --- | --- |
| S1 | Zee News, "Pune-based Cosmos bank duped of Rs 94 crore in 2 days in cyber attack", 14 Aug 2018 <https://zeenews.india.com/india/pune-based-cosmos-bank-duped-of-rs-94-crore-in-2-days-in-cyber-attack-2132968.html> | B | Malware on the switch, parallel switch, CBS not attacked, services shut down, FIR at Chatushringi |
| S2 | Hindustan Times (Pune), "Rs 94 crore stolen as gang hacks Pune bank's internal systems", 15 Aug 2018 | B | Totals, 28 countries, 12,000 Visa transactions, proxy switch, FIR sections |
| S3 | The Tribune, Shiv Kumar, "Hackers siphon off Rs 94 crore from Pune bank via ATMs in 21 countries", 14 Aug 2018 <https://www.tribuneindia.com/news/archive/nation/hackers-siphon-off-rs-94-crore-from-pune-bank-via-atms-in-21-countries-637300> | B | FIR figures, 450 dummy cards, Visa/RuPay detection, customers unaffected |
| S4 | Deccan Herald, "NPCI blames Cosmos Bank", 15 Aug 2018 | B | NPCI statement, repeated transactions noticed for about two hours, debit-card system shut |
| S5 | Hindustan Times, "Maha SIT to probe Rs 94 cr Cosmos Bank cyber theft", 17 Aug 2018 | B | Special Investigation Team, INR 94.42 crore, chairman's "22 nations" statement |
| S6 | Brian Krebs, "FBI Warns of 'Unlimited' ATM Cashout Blitz", KrebsOnSecurity, 12 Aug 2018 (updated) <https://krebsonsecurity.com/2018/08/fbi-warns-of-unlimited-atm-cashout-blitz/> | A/B | INR 805 million in 14,849 ATM transactions in 28 countries on 11 Aug; SWIFT on 13 Aug; FBI alert linked to Cosmos |
| S7 | Brian Krebs, "Indian Bank Hit in $13.5M Cyberheist After FBI ATM Cashout Warning", KrebsOnSecurity, Aug 2018 <https://krebsonsecurity.com/2018/08/indian-bank-hit-in-13-5m-cyberheist-after-fbi-atm-cashout-warning/> | A/B | FBI alert dated Friday 10 Aug, ALM Trading Limited at Hang Seng Bank, money from operating accounts |
| S8 | Securonix Threat Research, "Cosmos Bank SWIFT/ATM US$13.5 Million Cyber Attack" (Aug 2018) <https://www.securonix.com/blog/securonix-threat-research-cosmos-bank-swift-atm-us13-5-million-cyber-attack-detection-using-security-analytics/> | B | Malicious proxy switch, ISO 8583 forged replies, SWIFT MT103s, initial access "unconfirmed", Lazarus attribution, non-EMV cards |
| S9 | The Register, "Hackers faked Cosmos backend to hoodwink bank out of $13.5m", 29 Aug 2018 <https://www.theregister.com/2018/08/29/cosmo_bank_cyberheist/> | B | Corroborates S8, three MT103s, lateral movement |
| S10 | SecurityWeek, "North Korea-linked Hackers Stole $13.5 Million From Cosmos Bank: Report" <https://www.securityweek.com/north-korea-linked-hackers-stole-135-million-cosmos-bank-report/> | B | Malicious switch suppressed CBS checks (card number, status, PIN) |
| S11 | Punekar News, "Pune: 11 Accused Convicted in Cosmos Bank Cyber Attack Case", 23 Apr 2023 <https://www.punekarnews.in/pune-11-accused-convicted-in-cosmos-bank-cyber-attack-case-rs-94-crore-was-transferred-illegally/> | B | 18 arrests (Kolhapur, Ajmer, Indore, Mumbai), Hong Kong police freeze, chargesheets, 11 convicted |
| S12 | LatestLaws, "Cosmos Bank Cyber Fraud Case: Court convicts 11 accused", 24 Apr 2023 <https://www.latestlaws.com/latest-news/cosmos-bank-cyber-fraud-case-court-convicts-11-accused-198640> | B | 9 sentenced to 4 years, 2 to 3 years, IPC and IT Act convictions |
| S13 | Law Trend, "Pune Court Convicts 11 Accused in Cosmos Bank Cyber Fraud Case" <https://lawtrend.in/pune-court-convicts-11-accused-in-cosmos-bank-cyber-fraud-case/> | B | INR 5.72 crore of INR 13.92 crore recovered |
| S14 | US Department of Justice, "Three North Korean Military Hackers Indicted in Wide-Ranging Scheme...", 17 Feb 2021 <https://www.justice.gov/opa/pr/three-north-korean-military-hackers-indicted-wide-ranging-scheme-commit-cyberattacks-and> | A | ATM cash-out ("FASTCash") schemes; launderer's teams cashing out "a bank in India in 2018" (Cosmos not named in the quoted text) |
| S15 | RBI, RBI/2019-20/129 DoS.CO/CSITE/BC.4083/31.01.052/2019-20, 31 Dec 2019, "Comprehensive Cyber Security Framework for Primary (Urban) Cooperative Banks - A Graded Approach" | A | Regulatory response |
| S16 | RBI, DoS.CO/CSITE/BC.4084/31.01.015/2019-20, 31 Dec 2019, "Cyber Security controls for Third party ATM Switch Application Service Providers" (cited in RBI's Technology Vision for UCBs 2020-23) | A | Regulatory response |
| S18 | The Register, "India's Cosmos bank raided for $13m by hackers", 15 Aug 2018 <https://www.theregister.com/2018/08/15/cosmos_bank_raided/> | B | Cash-out window 15:00-22:00 local on Saturday; mules in 28 countries |
| S19 | GBHackers, "Cosmos Bank Cyber Attack - 11 Accused in Cyber Fraud Case" <https://gbhackers.com/cosmos-bank-cyber-attack/> | C | Most arrestees were ATM cash-out operators paid commission; four others wanted, three believed in Dubai (secondary, flagged in text) |
| S20 | IJIRL, "A Case Study on Cyber Security Threat to Cosmos Bank" (2023) | C | IPC sections at trial, 1,700-page chargesheet in Dec 2018 (secondary, flagged in text) |

## Conflicts in the public record

| Question | What sources say | How this project handles it |
| --- | --- | --- |
| Total stolen | INR 94 crore (S1), INR 94.42 crore (S5), about USD 13.5 million (S8) | Uses INR 94.42 crore |
| Countries | 28 (S2, S6), 21 (S3 quoting the chairman), 22 nations (S2, S5), "India and 28 other countries" (S11) | Uses 28 including India; notes the spread |
| Date of domestic RuPay withdrawals | 11 Aug (S6 counts both in the 11 Aug blitz), 13 Aug (S3) | Uses 11 Aug (S6) |
| SWIFT amount | INR 13.92 crore (S3), INR 3.94 crore in an early report (S2, superseded), about USD 2 million (S8) | Uses INR 13.92 crore |
| Initial access | Unconfirmed: spear phishing and/or third-party or remote-administration interface (S8, S9). Some pages state phishing as fact without evidence | Modelled as a labelled hypothesis, never as a finding |
| Attribution | Lazarus Group per private researchers (S8, S10). The US DOJ describes DPRK ATM cash-out schemes and money laundering for "a bank in India in 2018" (S14) but the quoted text does not name Cosmos. Indian convictions concern domestic operatives (S11, S12) | Presents as "attributed by researchers", not adjudicated |
| Customer impact | Customer accounts untouched; the bank bore the loss from its own accounts (S1, S3, S7) | Used as stated |

> Verify any figure you intend to quote formally against the original
> article; wording and numbers in secondary pages vary.
