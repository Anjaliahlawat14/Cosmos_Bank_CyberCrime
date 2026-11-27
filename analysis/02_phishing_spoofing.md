# 2. Phishing and Spoofing (Modelled Initial-Access Hypothesis)

> **Important.** The real entry vector has **not** been confirmed (S8, S9:
> "likely spear phishing and/or remote administration/third-party
> interface"). The three e-mails here are *simulated* to demonstrate how a
> bank's security team would analyse such lures. They are not evidence of how
> Cosmos Bank was breached, and the vendor "NovaPay Systems" is fictional.

Reproduce with `python src/header_analyzer.py data/emails/*.eml`.

## 2.1 The three lures

| Sample | Technique | SPF | DKIM | DMARC | Score |
| --- | --- | --- | --- | --- | --- |
| 1 `vendor_advisory_phish` | Combosquat `novapay-support.example` posing as the switch vendor; Reply-To to a free mailbox; asks for administrator credentials | pass (bounce domain only) | none | fail (p=none) | 130 |
| 2 `patch_macro_attachment` | Typosquat `novapay-systerns.example` (m replaced by rn); macro-enabled `.docm` | pass | pass | pass | 60 |
| 3 `exact_domain_cio_spoof` | Forged From of the bank's own domain asking the admin to install a remote-support tool | fail | none | fail, but delivered | 90 |

### Findings

1. **Authentication is not trust.** Sample 2 passes SPF, DKIM and DMARC
   because the attacker authenticated their *own* lookalike domain.
2. **The bank's own domain was spoofable.** The simulated policy for
   `cosmosbank.example` is `p=none` with a soft-fail SPF, so sample 3 was
   delivered (posture score 25/100). A switch administrator who is told to
   install "remote support" is also the most plausible route for the
   remote-administration alternative in S8.
3. **Relay evidence.** Sample 1 originates from a bulk relay
   (`203.0.113.77`, abuse confidence 97%) behind a private address; sample 2
   shows a compromised webmail host (`203.0.113.45`) relaying through the
   attacker's SMTP server.

## 2.2 Infrastructure and WHOIS

`python src/whois_lookup.py --pivot --as-of 2018-06-12 ...` measures domain
age **at first use** (12 June 2018):

| Domain | Created | Age at first use | Role |
| --- | --- | --- | --- |
| novapay-systerns.example | 2018-05-29 | 14 days | typosquat, macro lure |
| novapay-support.example | 2018-06-01 | 11 days | credential phish, remote-tool link |
| update-novapay.example | 2018-06-03 | 9 days | implant command-and-control |

All three share the registrar `NameBargain Ltd`, the nameserver pair
`ns1/ns2.shadowdns.example` and one privacy-proxied registrant e-mail
(`reg-4c1e@privacy-mail.example`): **the phishing infrastructure and the
C2 domain are one operator's.** The genuine vendor's domain dates from 2007.

## 2.3 Detection and prevention

* Enforce DMARC `p=reject` on the bank's own domain; reject or quarantine
  messages that fail it at the gateway.
* Alert on look-alikes of vendor and bank domains (edit distance, brand
  keyword, punycode) and on domains younger than 30 days.
* Treat any request for admin credentials or remote-tool installation as an
  out-of-band verification event (call the vendor on a known number).
* Block macro-enabled Office files from external senders by default.

## 2.4 Live-case tool matrix

| Question | Tool |
| --- | --- |
| SPF, DKIM, DMARC valid? | MXToolbox SuperTool; `dig +short TXT _dmarc.<domain>` |
| Raw header reading | MXToolbox Email Header Analyzer; Google Admin Toolbox Messageheader |
| IP and domain reputation | AbuseIPDB; VirusTotal; urlscan.io (sandboxed page load) |
| Registrant history | `whois <domain>`; registrar abuse contact |
