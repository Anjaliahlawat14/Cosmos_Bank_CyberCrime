#!/usr/bin/env python3
"""Detect a 'shadow switch': payment approvals the issuer host never saw.

Compares the switch log with the core-banking (CBS) authorisation log and the
card master. Works on the SIMULATED data in data/switch/.

    python src/switch_analyzer.py [--json outputs/switch_findings.json]

Detection rules
  R1  orphan approval   resp 00 on the switch but no CBS record (same STAN+RRN)
  R2  latency anomaly   reply faster than a CBS round trip could allow
  R3  unknown card      PAN not in the issuer's card master (never issued)
  R4  balance overrun   approved amount above the card's available balance
  R5  velocity burst    >= N approvals in a rolling window across the estate
"""
import argparse
import csv
import json
import statistics
import sys
from collections import deque
from datetime import datetime

from common import ROOT, crore

D = ROOT / "data" / "switch"


def load():
    sw = list(csv.DictReader(open(D / "switch_log.csv")))
    for r in sw:
        r["ts"] = datetime.fromisoformat(r["timestamp"])
        r["amt"] = int(r["amount_inr"])
        r["lat"] = int(r["latency_ms"])
    cbs = {(r["stan"], r["rrn"]) for r in csv.DictReader(open(D / "cbs_log.csv"))}
    master = {r["pan_masked"]: int(r["balance_inr"]) for r in csv.DictReader(open(D / "card_master.csv"))}
    return sw, cbs, master


def analyse(window_min=5, threshold=10, min_latency_ms=400):
    sw, cbs, master = load()
    appr = [r for r in sw if r["resp_code"] == "00"]
    r1 = [r for r in appr if (r["stan"], r["rrn"]) not in cbs]
    r1ids = {r["stan"] for r in r1}
    legit = [r for r in sw if r["stan"] not in r1ids]
    r2 = [r for r in sw if r["lat"] < min_latency_ms]
    r3 = [r for r in appr if r["pan_masked"] not in master]
    r4 = [r for r in appr if r["pan_masked"] in master and r["amt"] > master[r["pan_masked"]]]
    # R5: first time >= threshold orphan approvals fall inside a rolling window
    q, fire = deque(), None
    for r in sorted(r1, key=lambda x: x["ts"]):
        q.append(r["ts"])
        while (r["ts"] - q[0]).total_seconds() > window_min * 60:
            q.popleft()
        if len(q) >= threshold:
            fire = r["ts"]
            break
    first = min(r["ts"] for r in r1)
    return {
        "messages": len(sw), "approvals": len(appr),
        "orphan_approvals": len(r1), "orphan_inr": sum(r["amt"] for r in r1),
        "first_orphan": first.isoformat(), "last_orphan": max(r["ts"] for r in r1).isoformat(),
        "legit_median_latency_ms": statistics.median(r["lat"] for r in legit),
        "orphan_median_latency_ms": statistics.median(r["lat"] for r in r1),
        "fast_replies": len(r2), "fast_replies_also_orphan": len({r["stan"] for r in r2} & r1ids),
        "unknown_card_approvals": len(r3), "unknown_card_inr": sum(r["amt"] for r in r3),
        "unknown_cards_distinct": len({r["pan_masked"] for r in r3}),
        "balance_overrun_approvals": len(r4), "balance_overrun_inr": sum(r["amt"] for r in r4),
        "alarm_fires_at": fire.isoformat() if fire else None,
        "alarm_delay_s": int((fire - first).total_seconds()) if fire else None,
        "alarm_rule": f">= {threshold} orphan approvals within {window_min} min",
        "legit_rate_per_hour": round(len(legit) / ((max(r["ts"] for r in legit) - min(r["ts"] for r in legit)).total_seconds() / 3600), 1),
        "attack_rate_per_minute": round(len(r1) / ((max(r["ts"] for r in r1) - first).total_seconds() / 60), 1),
        "false_positives_r1": len([r for r in r1 if r["stan"] in {x["stan"] for x in legit}]),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    f = analyse()
    print("SHADOW-SWITCH DETECTION (simulated data)\n")
    print(f"Switch messages analysed : {f['messages']:,} ({f['approvals']:,} approvals)")
    print(f"R1 orphan approvals      : {f['orphan_approvals']:,} approved with NO issuer-host record = {crore(f['orphan_inr'])}")
    print(f"   window                : {f['first_orphan']}  ->  {f['last_orphan']}")
    print(f"R2 reply latency         : legit median {f['legit_median_latency_ms']:.0f} ms vs orphan median {f['orphan_median_latency_ms']:.0f} ms "
          f"({f['fast_replies_also_orphan']:,} of {f['fast_replies']:,} sub-400 ms replies are orphans)")
    print(f"R3 never-issued cards    : {f['unknown_cards_distinct']} distinct PANs, {f['unknown_card_approvals']:,} approvals, {crore(f['unknown_card_inr'])}")
    print(f"R4 balance overrun       : {f['balance_overrun_approvals']:,} approvals above available balance, {crore(f['balance_overrun_inr'])}")
    print(f"R5 velocity              : baseline {f['legit_rate_per_hour']}/hour vs attack {f['attack_rate_per_minute']}/minute")
    print(f"\nAlarm '{f['alarm_rule']}' would have fired {f['alarm_delay_s']} s after the first orphan approval")
    print("(public reports say the bank noticed repeated transactions after roughly two hours)")
    if a.json:
        json.dump(f, open(a.json, "w"), indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
