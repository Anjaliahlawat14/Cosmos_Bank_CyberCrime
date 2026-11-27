# 1. Legal Mapping, Remedies and Outcome

> **Which law applied?** The offences occurred in August 2018, so the Indian
> Penal Code (IPC), Code of Criminal Procedure and Indian Evidence Act
> governed the case (no retrospective penal law, Art. 20(1) of the
> Constitution). The Bharatiya Nyaya Sanhita 2023 (BNS), BNSS and BSA apply
> only to later offences; BNS numbers below are for comparison.

## 1.1 What was actually charged

* **FIR (as reported, Aug 2018):** IPC 379 (theft), 420 (cheating), 120B
  (conspiracy) and 34 (common intention), with IT Act sections 43, 65, 66C
  and 66D [S2].
* **At trial (secondary source):** IPC 120B, 420, 467, 468, 469, 471, 34 and
  the IT Act [S20]; convictions were under "relevant provisions of the IPC
  and IT Act" [S12].

## 1.2 Conduct mapped to law

| Conduct (reported) | India, law in force in 2018 | BNS equivalent (comparison) | International |
| --- | --- | --- | --- |
| Malware on the bank's systems, unauthorised access | IT Act s.43(a),(c), s.66 | IT Act unchanged; conspiracy BNS 61 | CFAA 18 USC 1030; Budapest Art. 2, 4, 5, 6; UK CMA 1990 s.1, 3 |
| Altering the switch software to create a proxy switch | IT Act s.65 (tampering with computer source documents), s.43 | IT Act unchanged | Budapest Art. 4 (data interference), 5 (system interference) |
| Cloning cards, using stolen card data | IT Act s.66C (use of another's unique identification feature); IPC 467, 468, 469, 471 (forgery, using forged records as genuine) | BNS 338, 336(3), 336(4), 340(2) | 18 USC 1029 (access devices); Budapest Art. 7 |
| ATM cash-out against forged approvals | IPC 379, 420; IT Act s.66D | BNS 303(2), 318(4) | 18 USC 1343, 1344 (wire and bank fraud); Budapest Art. 8 |
| Forged SWIFT instructions | IPC 420, 120B; IT Act s.43, 66 | BNS 318(4), 61(2) | 18 USC 1343, 1344, 1349; Budapest Art. 8 |
| Multi-country conspiracy | IPC 120B, 34; IT Act s.75 (extra-territorial reach) | BNS 61(2), 3(5) | Palermo Convention Art. 5; DOJ conspiracy charges [S14] |
| Cash-out crews and laundering | IPC 120B; PMLA 2002 s.3-4 (potentially applicable, not reported as charged) | BNS 61(2) | 18 USC 1956(h) (the launderer in [S14] pleaded to conspiracy to launder) |

## 1.3 Remedies and procedure used in the case

| Step | What happened or applies | Source |
| --- | --- | --- |
| Criminal complaint | FIR by a bank executive at Chatushringi police station, Pune | S2 |
| Specialist investigation | Maharashtra SIT with forensic institutions, Mumbai police and private cyber experts; bank hired a professional forensic agency | S2, S5 |
| Evidence | CCTV footage and technical investigation underpinned the chargesheet; electronic records required an s.65B Evidence Act certificate then (now BSA s.63) | S11 |
| Asset freeze and recovery | Hong Kong police helped freeze the beneficiary accounts; INR 5.72 crore of INR 13.92 crore recovered | S11, S13 |
| Prosecution | 18 arrested; 1,700-page chargesheet (nine accused) plus two supplementary chargesheets; 11 convicted on 22 April 2023, 9 sentenced to 4 years and 2 to 3 years, with fines | S11, S12 |
| Regulator | Bank reported to RBI (Visa and RuPay had alerted RBI); RBI later issued the UCB cyber-security framework and ATM-switch controls | S1, S15, S16 |

### Observations for the report

1. **The convicted were operatives, not planners.** Reports describe most
   arrestees as ATM cash-out workers who followed handlers' instructions and
   received commissions [S19, flagged secondary]; the overseas organisers
   were not brought to trial in India.
2. **International cooperation worked at the edges.** Police-to-police
   cooperation with Hong Kong froze part of the SWIFT money. Access to the
   masterminds depends on mutual legal assistance and extradition, which
   India cannot rely on the Budapest Convention for (India is not a party).
3. **Civil liability.** Customers lost nothing, so s.46 IT Act adjudication
   and RBI's customer-liability rules were not triggered; the bank absorbed the
   loss [S1, S3].
4. **Duty to report.** Incidents had to be reported to RBI and CERT-In (IT
   Act s.70B and the 2013 CERT-In Rules at the time).

> Section numbers should be confirmed on <https://www.indiacode.nic.in>
> before formal use, especially BNS equivalents.
