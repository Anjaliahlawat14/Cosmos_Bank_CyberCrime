#!/usr/bin/env python3
"""Profile the ATM cash-out: geography, timing, terminals, card reuse, cities.

Uses orphan approvals from switch_analyzer. SIMULATED distribution; totals and
counts are reconciled against published figures.

    python src/atm_cashout_analyzer.py [--csv outputs/cashout_by_country.csv]
"""
import argparse
import csv
import statistics
import sys
from collections import Counter, defaultdict

from common import crore, load_facts
from switch_analyzer import load


def bar(n, mx, width=40):
    return "#" * max(1, round(width * n / mx))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--csv")
    a = ap.parse_args(argv)
    sw, cbs, master = load()
    att = [r for r in sw if r["resp_code"] == "00" and (r["stan"], r["rrn"]) not in cbs]
    by_c = defaultdict(lambda: [0, 0, set()])
    for r in att:
        c = by_c[r["acquirer_country"]]
        c[0] += 1
        c[1] += r["amt"]
        c[2].add(r["terminal_id"])
    print(f"ATM CASH-OUT PROFILE: {len(att):,} transactions, {crore(sum(r['amt'] for r in att))}, {len(by_c)} countries\n")
    print(f"{'CC':<4}{'TXNS':>7}{'INR crore':>11}{'ATMs':>6}")
    rows = sorted(by_c.items(), key=lambda kv: -kv[1][1])
    for cc, (n, amt, t) in rows[:10]:
        print(f"{cc:<4}{n:>7,}{amt / 1e7:>11.2f}{len(t):>6}")
    print(f"... and {len(rows) - 10} more countries (full list: --csv)")
    intl = [r for r in att if r["network"] == "VISA"]
    dom = [r for r in att if r["network"] == "RUPAY"]
    f = load_facts()
    print("\nRECONCILIATION WITH PUBLISHED FIGURES")
    print(f"  Visa / overseas : {len(intl):,} txns, {crore(sum(r['amt'] for r in intl))}   published: {f['atm_overseas_inr_crore']['txns']:,} txns, INR {f['atm_overseas_inr_crore']['value']} crore")
    print(f"  RuPay / domestic: {len(dom):,} txns, {crore(sum(r['amt'] for r in dom))}   published: {f['atm_domestic_inr_crore']['txns']:,} txns, INR {f['atm_domestic_inr_crore']['value']} crore")
    print(f"  Total           : {len(att):,} txns   published: {f['atm_total_inr_million']['txns']:,} txns / INR {f['atm_total_inr_million']['value']} million")
    # timing
    per_h = Counter(r["ts"].replace(minute=0, second=0).strftime("%H:00") for r in att)
    mx = max(per_h.values())
    print("\nWITHDRAWALS PER HOUR (11 Aug 2018, IST)")
    for h in sorted(per_h):
        print(f"  {h} {per_h[h]:>5,} {bar(per_h[h], mx)}")
    # card reuse
    per_card = Counter(r["pan_masked"] for r in intl)
    print(f"\nCARD REUSE (overseas): {len(per_card)} cloned cards, {statistics.mean(per_card.values()):.1f} withdrawals/card on average, max {max(per_card.values())}")
    hop = defaultdict(set)
    for r in intl:
        hop[r["pan_masked"]].add(r["acquirer_country"])
    multi = sum(1 for v in hop.values() if len(v) >= 3)
    print(f"  {multi} cards were used in 3+ countries within the same 7-hour window (physically impossible for one holder)")
    # domestic cities
    cities = Counter(r["terminal_id"].split("-")[0] for r in dom)
    print("\nDOMESTIC CASH-OUT CITIES (match the reported arrest locations; cash-out cities themselves are not independently confirmed)")
    for c, n in cities.most_common():
        amt = sum(r["amt"] for r in dom if r["terminal_id"].startswith(c))
        print(f"  {c:<10}{n:>6,} txns  {crore(amt)}")
    dom_cards = Counter(r["pan_masked"] for r in dom)
    print(f"  {len(dom_cards)} real customer cards cloned; {sum(1 for r in dom if r['amt'] == 10000) / len(dom):.0%} of withdrawals sit at INR 10,000 (a per-withdrawal cap assumed for the simulation)")
    if a.csv:
        with open(a.csv, "w", newline="") as fh:
            cw = csv.writer(fh)
            cw.writerow(["country", "txns", "inr", "atm_terminals"])
            for cc, (n, amt, t) in rows:
                cw.writerow([cc, n, amt, len(t)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
