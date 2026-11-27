#!/usr/bin/env python3
"""Generate the SIMULATED artefacts for the Cosmos Bank case study.

Grounding: totals, counts, dates and the shape of the attack come from public
reporting (data/published_facts.json). Everything else (card numbers, ATM
IDs, e-mails, hashes, per-transaction amounts, country split, SWIFT times) is
invented. Domains use the reserved ".example" TLD; IPs use RFC 5737 ranges.
Deterministic (seeded).
"""
import base64
import csv
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IST = timezone(timedelta(hours=5, minutes=30))
random.seed(20180811)


def w(path, text):
    p = ROOT / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def csvw(path, header, rows):
    p = ROOT / path
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="") as f:
        cw = csv.writer(f)
        cw.writerow(header)
        cw.writerows(rows)


# ======================================================== spear-phishing (hypothesis)
DOCM = b"SIMULATED-DOCM-PLACEHOLDER: no macro, no payload. Training artefact only.\n"


def make_eml(name, ts, headers, body, attach=None):
    m = EmailMessage()
    d = lambda s: format_datetime(ts - timedelta(seconds=s))  # noqa: E731
    for k, v in headers:
        m[k] = v.replace("{T0}", d(0)).replace("{T3}", d(3))
    m["Date"] = d(9)
    m.set_content(body)
    if attach:
        fn, data = attach
        m.add_attachment(data, maintype="application", subtype="vnd.ms-word.document.macroEnabled.12", filename=fn)
    (ROOT / "data/emails" / name).write_bytes(m.as_bytes())


T1 = datetime(2018, 6, 12, 10, 14, 5, tzinfo=IST)
make_eml("sample1_vendor_advisory_phish.eml", T1, [
    ("Return-Path", "<bounce@mailer-hub.example>"),
    ("Received", "from relay2.mailer-hub.example (unknown [203.0.113.77]) by mx.cosmosbank.example (Postfix) with ESMTP id 3B7A19C2 for <it-admin@cosmosbank.example>; {T0}"),
    ("Received", "from [10.4.4.9] (helo=localhost) by relay2.mailer-hub.example with SMTP; {T3}"),
    ("Authentication-Results", "mx.cosmosbank.example; spf=pass smtp.mailfrom=mailer-hub.example; dkim=none; dmarc=fail (p=none) header.from=novapay-support.example"),
    ("From", '"NovaPay Systems Support" <security-advisory@novapay-support.example>'),
    ("To", "it-admin@cosmosbank.example"),
    ("Reply-To", "advisory.desk77@mail-box.example"),
    ("Subject", "URGENT: Switch security advisory - verify admin credentials within 24 hours"),
    ("Message-ID", "<20180612101401.88AF@mailer-hub.example>"),
    ("X-Mailer", "PHPMailer 5.2.1"),
], """Dear Switch Administrator,

A critical vulnerability affects your NovaPay Systems payment switch release.
You must verify your administrator credentials immediately to receive the patch,
otherwise your switch licence will be suspended.

Support portal: https://novapay-support.example/portal/login?ref=4471

Please sign in with your switch administrator username and password.

NovaPay Systems Security Team
""")

make_eml("sample2_patch_macro_attachment.eml", T1 + timedelta(days=3, hours=2), [
    ("Return-Path", "<ops@novapay-systerns.example>"),
    ("Received", "from smtp.novapay-systerns.example (smtp.novapay-systerns.example [198.51.100.200]) by mx.cosmosbank.example (Postfix) with ESMTPS id 9C44D1E0 for <switch-ops@cosmosbank.example>; {T0}"),
    ("Received", "from webmail.compromised-shop.example (webmail.compromised-shop.example [203.0.113.45]) by smtp.novapay-systerns.example with ESMTPSA; {T3}"),
    ("Authentication-Results", "mx.cosmosbank.example; spf=pass smtp.mailfrom=novapay-systerns.example; dkim=pass header.d=novapay-systerns.example header.s=s1; dmarc=pass (p=quarantine) header.from=novapay-systerns.example"),
    ("From", '"NovaPay Systems Service Desk" <ops@novapay-systerns.example>'),
    ("To", "switch-ops@cosmosbank.example"),
    ("Subject", "Patch instructions for ATM switch release - macro-enabled checklist attached"),
    ("Message-ID", "<5521.17.8812@novapay-systerns.example>"),
    ("X-Mailer", "Microsoft Outlook 16.0"),
], """Hello Switch Operations,

Please open the attached checklist and click "Enable Content" so the
protected deployment form can display the patch steps for your release.

Regards,
NovaPay Service Desk
""", attach=("ATM_Switch_Patch_Checklist.docm", DOCM))

make_eml("sample3_exact_domain_cio_spoof.eml", T1 + timedelta(days=9, hours=4), [
    ("Return-Path", "<cio@cosmosbank.example>"),
    ("Received", "from unknown (HELO cosmosbank.example) ([203.0.113.77]) by mx.cosmosbank.example (Postfix) with SMTP id C0FFEE77 for <it-admin@cosmosbank.example>; {T0}"),
    ("Authentication-Results", "mx.cosmosbank.example; spf=fail smtp.mailfrom=cosmosbank.example; dkim=none; dmarc=fail (p=none) header.from=cosmosbank.example"),
    ("X-Spam-Status", "No, score=0.9 (DMARC policy is monitor-only for this domain)"),
    ("From", '"Chief Information Officer" <cio@cosmosbank.example>'),
    ("To", "it-admin@cosmosbank.example"),
    ("Subject", "Quick request: install vendor remote support tool today"),
    ("Message-ID", "<spoof-cio-001@cosmosbank.example>"),
    ("X-Mailer", "swaks v20190914.0"),
], """Please install the vendor remote support tool from the link below on the switch
admin server before 5 pm today and send me the session password. This is urgent.

https://novapay-support.example/remote/setup.msi

CIO Office
""")

# ======================================================== fixtures
rk = lambda n: base64.b64encode(bytes(random.randrange(256) for _ in range(n))).decode()  # noqa: E731
w("data/fixtures/dns_fixtures.json", json.dumps({
    "cosmosbank.example": {"spf": "v=spf1 ip4:192.0.2.0/24 ~all", "dmarc": "v=DMARC1; p=none", "dkim": {}},
    "novapay-systems.example": {"spf": "v=spf1 ip4:192.0.2.128/25 -all", "dmarc": "v=DMARC1; p=reject; rua=mailto:d@novapay-systems.example",
                                 "dkim": {"s1": "v=DKIM1; k=rsa; p=" + rk(294)}},
    "novapay-support.example": {"spf": "v=spf1 ip4:203.0.113.77 ~all", "dmarc": "v=DMARC1; p=none", "dkim": {}},
    "novapay-systerns.example": {"spf": "v=spf1 ip4:198.51.100.200 -all", "dmarc": "v=DMARC1; p=quarantine; rua=mailto:r@novapay-systerns.example",
                                  "dkim": {"s1": "v=DKIM1; k=rsa; p=" + rk(162)}},
    "mailer-hub.example": {"spf": "v=spf1 ip4:203.0.113.0/24 ~all", "dmarc": None, "dkim": {}},
    "update-novapay.example": {"spf": None, "dmarc": None, "dkim": {}},
}, indent=2))

reg = lambda c, ns, em, rr="NameBargain Ltd (simulated)": {  # noqa: E731
    "registrar": rr, "created": c, "updated": c, "expires": str(int(c[:4]) + 1) + c[4:], "nameservers": ns,
    "status": "clientTransferProhibited", "registrant": "REDACTED FOR PRIVACY (proxy)", "registrant_email": em,
    "abuse_contact": "abuse@namebargain.example"}
shadow = ["ns1.shadowdns.example", "ns2.shadowdns.example"]
w("data/fixtures/whois_fixtures.json", json.dumps({
    "cosmosbank.example": {"registrar": "Trusted Registrar Inc (simulated)", "created": "2003-02-11", "updated": "2018-01-09", "expires": "2020-02-11",
                           "nameservers": ["ns1.bank-dns.example", "ns2.bank-dns.example"], "status": "clientTransferProhibited",
                           "registrant": "Bank (simulated)", "registrant_email": "domains@cosmosbank.example", "abuse_contact": "abuse@cosmosbank.example"},
    "novapay-systems.example": {"registrar": "Trusted Registrar Inc (simulated)", "created": "2007-06-20", "updated": "2018-03-01", "expires": "2020-06-20",
                                "nameservers": ["ns1.novapay-dns.example"], "status": "clientTransferProhibited",
                                "registrant": "NovaPay Systems (fictional vendor)", "registrant_email": "domains@novapay-systems.example",
                                "abuse_contact": "abuse@novapay-systems.example"},
    "novapay-support.example": reg("2018-06-01", shadow, "reg-4c1e@privacy-mail.example"),
    "novapay-systerns.example": reg("2018-05-29", shadow, "reg-4c1e@privacy-mail.example"),
    "update-novapay.example": reg("2018-06-03", shadow, "reg-4c1e@privacy-mail.example"),
    "mailer-hub.example": reg("2018-03-14", ["ns1.cheapdns.example"], "billing@mailer-hub.example", "CheapReg (simulated)"),
}, indent=2))

w("data/fixtures/threat_intel_fixtures.json", json.dumps({
    "_note": "SIMULATED reputation data shaped like AbuseIPDB / VirusTotal output",
    "ips": {
        "203.0.113.77": {"abuse_confidence": 97, "reports": 312, "asn": "AS64500", "isp": "BulletProofHost (sim)", "country": "XX", "usage": "Data Center", "categories": ["Phishing", "Email Spam"]},
        "203.0.113.45": {"abuse_confidence": 88, "reports": 140, "asn": "AS64501", "isp": "SharedHost Co (sim)", "country": "XX", "usage": "Web Hosting", "categories": ["Phishing", "Compromised host"]},
        "198.51.100.200": {"abuse_confidence": 71, "reports": 55, "asn": "AS64502", "isp": "CloudRent (sim)", "country": "XX", "usage": "Data Center", "categories": ["Email Spam"]},
        "198.51.100.23": {"abuse_confidence": 94, "reports": 201, "asn": "AS64500", "isp": "BulletProofHost (sim)", "country": "XX", "usage": "Data Center", "categories": ["Malware C2"]}},
    "domains": {
        "novapay-support.example": {"vt_malicious": 13, "vt_total": 67, "tags": ["phishing"]},
        "novapay-systerns.example": {"vt_malicious": 8, "vt_total": 67, "tags": ["phishing", "typosquat"]},
        "update-novapay.example": {"vt_malicious": 16, "vt_total": 67, "tags": ["c2"]}},
}, indent=2))

# ======================================================== implant artefacts (simulated)
cfg = {
    "profile": "SHADOW-SWITCH-SIM", "version": "0.4-sim", "campaign": "COSMOS-CASHOUT-2018-SIM",
    "listen": "0.0.0.0:8583",
    "behaviour": {"auto_reply_mti": "0210", "auto_reply_field39": "00", "forward_to_cbs": False,
                  "skip_pin_and_status_checks": True, "override_limits": True},
    "scope": {"bin_prefixes": ["411199", "607199"], "networks": ["VISA", "RUPAY"]},
    "c2": ["https://update-novapay.example/api/sync", "https://198.51.100.23/gate"],
    "mutex": "Global\\SwitchSync_2C9A", "beacon_interval_s": 600,
    "user_agent": "Mozilla/5.0 (Windows NT 6.1; Win64; x64) SwSim/0.4"}
KEY = 0x6C
w("data/malware/config_blob.b64", base64.b64encode(bytes(b ^ KEY for b in json.dumps(cfg, separators=(",", ":")).encode())).decode() + "\n")
hs = {n: sha(("SIMULATED:" + n).encode()) for n in ["stage2_loader.ps1", "winupd.dll", "swhook.dll", "svcmgr.exe"]}
w("data/malware/sandbox_report_sim.json", json.dumps({
    "_note": "SIMULATED behaviour report inferred from public descriptions (Securonix, The Register). No real malware executed or created.",
    "sample": {"name": "ATM_Switch_Patch_Checklist.docm", "sha256": sha(DOCM), "type": "Word macro-enabled (simulated)"},
    "process_tree": [
        {"pid": 3100, "image": "WINWORD.EXE", "cmd": "ATM_Switch_Patch_Checklist.docm"},
        {"pid": 3320, "image": "powershell.exe", "parent": 3100, "cmd": "-nop -w hidden -enc <SIMULATED-BASE64>"},
        {"pid": 3544, "image": "svcmgr.exe", "parent": 3320, "sha256": hs["svcmgr.exe"]},
        {"pid": 3720, "image": "rundll32.exe", "parent": 3544, "cmd": "C:\\ProgramData\\wu\\winupd.dll,Run"}],
    "file_events": [
        {"op": "create", "path": "C:\\ProgramData\\wu\\winupd.dll", "sha256": hs["winupd.dll"]},
        {"op": "create", "path": "C:\\ProgramData\\wu\\svcmgr.exe", "sha256": hs["svcmgr.exe"]},
        {"op": "create", "path": "C:\\ProgramData\\wu\\stage2_loader.ps1", "sha256": hs["stage2_loader.ps1"]},
        {"op": "create", "path": "D:\\switch\\bin\\swhook.dll", "sha256": hs["swhook.dll"], "note": "unsigned module placed beside the switch application (lateral stage)"}],
    "registry_events": [
        {"op": "set", "key": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinUpdSvc", "value": "rundll32.exe C:\\ProgramData\\wu\\winupd.dll,Run"}],
    "network_events": [
        {"proto": "dns", "query": "update-novapay.example", "answer": "198.51.100.23"},
        {"proto": "https", "dst": "198.51.100.23:443", "uri": "/api/sync", "interval_s": 600},
        {"proto": "smb", "src": "workstation", "dst": "switch-app-server", "note": "admin share access with valid credentials (lateral movement)"}],
    "mutex": ["Global\\SwitchSync_2C9A"],
    "behaviours": ["macro auto-open", "hidden powershell", "dropper in ProgramData", "service persistence", "HTTPS beaconing",
                   "lateral movement with valid accounts", "unsigned module loaded by switch process",
                   "ISO 8583 0200 requests answered locally with 0210/39=00", "CBS forwarding suppressed"]}, indent=2))

# ======================================================== switch / CBS / SWIFT (simulated)
def iso(t):
    return t.isoformat()


BANK_VISA_BIN, BANK_RUPAY_BIN = "411199", "607199"
cards = []
for i in range(3000):
    net = "VISA" if i % 2 == 0 else "RUPAY"
    bin_ = BANK_VISA_BIN if net == "VISA" else BANK_RUPAY_BIN
    cards.append((f"{bin_}XXXXXX{i:04d}", bin_, net, random.randrange(2000, 250000, 500)))
csvw("data/switch/card_master.csv", ["pan_masked", "bin", "network", "balance_inr"], cards)
master = {c[0]: c for c in cards}
rupay = [c for c in cards if c[2] == "RUPAY"]

sw, cbs, stan = [], [], 100000


def nxt():
    global stan
    stan += 1
    return f"{stan:06d}", f"RRN{stan * 7:09d}"


# legitimate domestic ATM traffic 9-11 Aug (08:00-22:00 weighted), never touching the attack cards' cash-out burst pattern
start = datetime(2018, 8, 9, 0, 0, tzinfo=IST)
for _ in range(2600):
    t = start + timedelta(seconds=random.randrange(0, 3 * 86400))
    if not 7 <= t.hour <= 22:
        continue
    c = random.choice(cards)
    amt = random.choice([500, 1000, 2000, 3000, 5000, 7000, 10000])
    ok = amt <= c[3]
    s, rrn = nxt()
    lat = random.randint(700, 2600)
    sw.append([s, rrn, iso(t), "0210", c[0], c[1], c[2], "010000", amt, "IN", f"IN-ATM-{random.randint(1, 120):03d}", "00" if ok else "51", lat])
    cbs.append([s, rrn, iso(t + timedelta(milliseconds=lat // 3)), c[0], amt, "00" if ok else "51", c[3] - (amt if ok else 0)])

# attack: Saturday 11 Aug 2018, 15:00-22:00 IST
W0 = datetime(2018, 8, 11, 15, 0, tzinfo=IST)
TOT_INTL, TOT_DOM, N_INTL, N_DOM = 780_000_000, 25_000_000, 12000, 2849   # INR; counts per published reports
raw = [random.uniform(20000, 110000) for _ in range(N_INTL)]
k = TOT_INTL / sum(raw)
intl = [max(5000, round(x * k / 100) * 100) for x in raw]
intl[-1] += TOT_INTL - sum(intl)
dom = [10000 if random.random() < 0.7 else random.randrange(2000, 9900, 100) for _ in range(N_DOM)]
for _ in range(100000):
    d = TOT_DOM - sum(dom)
    if d == 0:
        break
    i = random.randrange(N_DOM)
    step = max(d, -1000) if d < 0 else min(d, 1000)
    if 1000 <= dom[i] + step <= 10000:
        dom[i] += step
assert sum(intl) == TOT_INTL and sum(dom) == TOT_DOM, (sum(intl), sum(dom))

COUNTRIES = ["CA", "HK", "US", "GB", "AE", "RU", "SG", "MY", "TH", "ID", "PH", "JP", "KR", "AU", "NZ", "DE", "FR", "IT", "ES", "NL", "TR", "ZA", "BR", "MX", "EG", "SA", "CH"]
wts = [14, 12] + [random.uniform(1.5, 5) for _ in range(len(COUNTRIES) - 2)]   # CA/HK named in reports; rest illustrative
fake_pans = [f"{BANK_VISA_BIN}XXXXXX{9000 + i:04d}" for i in range(450)]       # never issued -> absent from card master
assert not set(fake_pans) & set(master)
CITIES = ["KOLHAPUR", "AJMER", "INDORE", "MUMBAI"]
dom_pans = [c[0] for c in random.sample(rupay, 700)]                          # real customer card data cloned
DUR = 7 * 3600


def when():
    return W0 + timedelta(seconds=int(random.betavariate(1.2, 1.6) * DUR))


for a in intl:
    cc = random.choices(COUNTRIES, weights=wts)[0]
    t, (s, rrn) = when(), nxt()
    sw.append([s, rrn, iso(t), "0210", random.choice(fake_pans), BANK_VISA_BIN, "VISA", "010000", a, cc, f"{cc}-ATM-{random.randint(1, 40):03d}", "00", random.randint(18, 90)])
for a in dom:
    t, (s, rrn) = when(), nxt()
    city = random.choice(CITIES)
    sw.append([s, rrn, iso(t), "0210", random.choice(dom_pans), BANK_RUPAY_BIN, "RUPAY", "010000", a, "IN", f"{city}-ATM-{random.randint(1, 15):03d}", "00", random.randint(18, 90)])
sw.sort(key=lambda r: r[2])
csvw("data/switch/switch_log.csv", ["stan", "rrn", "timestamp", "mti", "pan_masked", "bin", "network", "proc_code", "amount_inr", "acquirer_country", "terminal_id", "resp_code", "latency_ms"], sw)
cbs.sort(key=lambda r: r[2])
csvw("data/switch/cbs_log.csv", ["stan", "rrn", "timestamp", "pan_masked", "amount_inr", "cbs_resp", "balance_after_inr"], cbs)

# SWIFT: 40 baseline messages (6 weeks) + 3 anomalous MT103 on Mon 13 Aug (times simulated)
RATE = 69.60
base_b = [("BENE-%02d" % i, random.choice(["NPCI SETTLEMENT", "CORRESPONDENT NOSTRO", "VENDOR LOGISTICS", "MUTUAL FUND SETTLEMENT", "STAFF TRAINING ABROAD"]), random.choice(["US", "GB", "SG", "AE", "DE"])) for i in range(8)]
sr = []
for i in range(40):
    t = datetime(2018, 7, 2, 11, 0, tzinfo=IST) + timedelta(days=i, minutes=random.randint(0, 360))
    if t.weekday() >= 5:
        continue
    b = random.choice(base_b)
    usd = random.choice([4000, 12000, 25000, 40000, 75000, 120000])
    sr.append([iso(t), "MT103", f"REF{i:04d}", "TESTINBBXXX", f"TEST{b[2]}XXXXX", b[0], b[1], b[2], usd, round(usd * RATE), "SAA_OP_%02d" % random.choice([2, 3, 5]), "SAA_OP_%02d" % random.choice([8, 9]), "BUSINESS_HOURS"])
t13 = datetime(2018, 8, 13, 13, 41, 20, tzinfo=IST)
for j, usd in enumerate([700_000, 650_000, 650_000]):
    sr.append([iso(t13 + timedelta(minutes=j * 6 + random.randint(0, 3))), "MT103", f"REF9{j:03d}", "TESTINBBXXX", "TESTHKHHXXX", "ALM-TRADING-LTD", "ALM TRADING LIMITED (named in media reports)", "HK", usd, round(usd * RATE), "SAA_OP_07", "SAA_OP_07", "BUSINESS_HOURS"])
csvw("data/switch/swift_log.csv", ["timestamp", "msg_type", "reference", "sender_bic", "receiver_bic", "beneficiary_id", "beneficiary_name", "beneficiary_country", "amount_usd", "amount_inr", "maker_id", "checker_id", "time_class"], sr)
print("generated: switch", len(sw), "rows; cbs", len(cbs), "rows; swift", len(sr), "rows; docm sha256", sha(DOCM))
