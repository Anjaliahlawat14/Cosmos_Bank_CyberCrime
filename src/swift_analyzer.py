#!/usr/bin/env python3
"""Flag anomalous SWIFT MT103 payments and plan the recovery.

SIMULATED log: 3 fraudulent MT103 (USD 2.0 m = INR 13.92 crore, matching the
published total) hidden among routine messages.

    python src/swift_analyzer.py
"""
import csv
import statistics
import sys
from datetime import datetime

from common import ROOT, crore, load_facts


def main():
    rows = list(csv.DictReader(open(ROOT / "data/switch/swift_log.csv")))
    for r in rows:
        r["ts"] = datetime.fromisoformat(r["timestamp"])
        r["usd"] = int(r["amount_usd"])
        r["inr"] = int(r["amount_inr"])
    cutoff = datetime.fromisoformat("2018-08-10T00:00:00+05:30")
    train = [r for r in rows if r["ts"] < cutoff]          # 6-week baseline before the incident
    known = {r["beneficiary_id"] for r in train}
    corridors = {r["beneficiary_country"] for r in train}
    amounts = [r["usd"] for r in train]
    mu, sd, p99 = statistics.mean(amounts), statistics.pstdev(amounts), sorted(amounts)[int(len(amounts) * 0.99) - 1]
    print(f"Baseline ({len(train)} msgs, {len(known)} beneficiaries, {len(corridors)} corridors): mean USD {mu:,.0f}, sd {sd:,.0f}, max USD {max(amounts):,}\n")
    flagged = []
    for r in rows:
        why = []
        if r["beneficiary_id"] not in known:
            why.append("beneficiary not seen in the 6-week baseline")
        if r["usd"] > p99:
            why.append(f"amount USD {r['usd']:,} above baseline maximum (z={(r['usd'] - mu) / sd:.1f})")
        if r["maker_id"] == r["checker_id"]:
            why.append("maker and checker are the same operator (four-eyes control defeated)")
        if r["beneficiary_country"] not in corridors:
            why.append(f"new corridor ({r['beneficiary_country']}) never used in baseline")
        if why:
            flagged.append((r, why))
    cluster = [r for r, _ in flagged if r["beneficiary_id"] == "ALM-TRADING-LTD"]
    span = (max(r["ts"] for r in cluster) - min(r["ts"] for r in cluster)).total_seconds() / 60
    print(f"{'TIME':<26}{'REF':<9}{'USD':>10}  BENEFICIARY / FLAGS")
    for r, why in flagged:
        print(f"{r['timestamp']:<26}{r['reference']:<9}{r['usd']:>10,}  {r['beneficiary_name']}")
        for x in why:
            print(f"{'':<46}- {x}")
    tot = sum(r["inr"] for r in cluster)
    f = load_facts()
    print(f"\n{len(cluster)} messages inside {span:.0f} minutes to one new beneficiary: USD {sum(r['usd'] for r in cluster):,} = {crore(tot)}")
    print(f"Published: {f['swift_inr_crore']['messages']} x MT103 = INR {f['swift_inr_crore']['value']} crore (~USD {f['swift_inr_crore']['usd_approx_million']} m)  -> reconciles: {tot == int(f['swift_inr_crore']['value'] * 1e7)}")
    rec = f["recovered_inr_crore"]["value"]
    print(f"\nRECOVERY (published): INR {rec} crore of INR {f['swift_inr_crore']['value']} crore = {rec / f['swift_inr_crore']['value']:.0%} frozen with Hong Kong police help")
    print("Recall playbook: (1) MT192/MT199 recall to the beneficiary bank within hours; (2) police-to-police freeze request;")
    print("(3) FIR + SWIFT message copies as evidence; (4) court order for repatriation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
