#!/usr/bin/env python3
"""Draw the report figures into outputs/: architecture, timeline, loss breakdown."""
import sys
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from common import load_facts  # noqa: E402
from switch_analyzer import analyse, load  # noqa: E402

NAVY, RED, GREY, GREEN = "#1F3A5F", "#B3342B", "#8A94A6", "#2E7D4F"


def box(ax, x, y, w, h, text, fc="#E8EEF7", ec=NAVY, fs=8.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08", fc=fc, ec=ec, lw=1.3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight="bold" if bold else "normal")


def arrow(ax, x1, y1, x2, y2, color=NAVY, ls="-", text=None, ty=0.12):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", color=color, lw=1.6, ls=ls))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + ty, text, ha="center", fontsize=7.5, color=color)


def architecture():
    fig, axes = plt.subplots(2, 1, figsize=(10, 5.6))
    for ax, title in zip(axes, ["A. Normal authorisation path", "B. Compromised path (shadow switch)"]):
        ax.set_xlim(0, 10)
        ax.set_ylim(0, 2)
        ax.axis("off")
        ax.set_title(title, loc="left", fontsize=10, fontweight="bold", color=NAVY)
    a, b = axes
    xs = [0.1, 2.3, 4.6, 7.0]
    labels = ["ATM / acquirer\n(any country)", "Card network\n(Visa / RuPay-NFS)", "Bank payment switch", "Core banking (CBS)\nbalance, status, PIN"]
    for ax in (a, b):
        for x, l in zip(xs, labels):
            box(ax, x, 0.55, 2.0 if x < 7 else 2.6, 0.9, l, fc="#E8EEF7" if ax is a or l != labels[2] else "#F6D9D6",
                ec=NAVY if ax is a or l != labels[2] else RED, bold=(l == labels[2] and ax is b))
    for x1, x2 in [(2.1, 2.3), (4.3, 4.6), (6.6, 7.0)]:
        arrow(a, x1, 1.0, x2, 1.0)
    arrow(a, 7.0, 0.7, 6.6, 0.7, GREEN, text="0210 reply: 00 only if CBS agrees", ty=-0.3)
    for x1, x2 in [(2.1, 2.3), (4.3, 4.6)]:
        arrow(b, x1, 1.0, x2, 1.0)
    b.text(5.6, 1.65, "implant answers 0200 locally: 0210 with response code 00", ha="center", fontsize=8, color=RED, fontweight="bold")
    arrow(b, 6.6, 1.0, 7.0, 1.0, GREY, ls="--")
    b.text(8.3, 0.25, "never sees the request: no balance, card or PIN checks", ha="center", fontsize=7.8, color=RED)
    b.text(5.6, 0.1, "approval goes straight back", fontsize=7.5, color=GREEN, ha="center")
    fig.text(0.5, 0.005, "Schematic based on public descriptions of the attack (FIR, Securonix). Component names generic.", ha="center", fontsize=7.5, style="italic", color="#555")
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    fig.savefig(ROOT / "outputs/fig_architecture.png", dpi=170)
    plt.close(fig)


def timeline():
    sw, cbs, _ = load()
    att = sorted([r for r in sw if r["resp_code"] == "00" and (r["stan"], r["rrn"]) not in cbs], key=lambda r: r["ts"])
    t0 = att[0]["ts"]
    amt = Counter()
    for r in att:
        amt[int((r["ts"] - t0).total_seconds() // 60)] += r["amt"]
    xs, cum, run = list(range(0, 421)), [], 0
    for m in xs:
        run += amt.get(m, 0)
        cum.append(run / 1e7)
    f = analyse()
    fig, ax = plt.subplots(figsize=(10, 4.6))
    ax.plot([x / 60 for x in xs], cum, color=RED, lw=2.2)
    ax.fill_between([x / 60 for x in xs], cum, color=RED, alpha=0.12)
    ax.axvline(f["alarm_delay_s"] / 3600, color=GREEN, ls="--")
    ax.text(0.12, 70, "Rule 'orphan approvals'\nwould alarm at +24 s", color=GREEN, fontsize=8.5, va="center")
    ax.axvline(2, color=GREY, ls=":")
    ax.text(2.08, 9, "Bank reportedly noticed repeated\ntransactions after ~2 h (public reports)", color="#444", fontsize=8.5, va="center")
    ax.axvline(7, color=GREY, ls=":")
    ax.text(6.92, 8, "22:00", ha="right", fontsize=8, color="#444")
    ax.set_xlim(0, 7.2)
    ax.set_xlabel("Hours after 15:00 IST, Saturday 11 August 2018")
    ax.set_ylabel("Cumulative ATM withdrawals (INR crore)")
    ax.set_title("ATM cash-out: 14,849 forged approvals, INR 80.5 crore in 7 hours (simulated timing)", fontsize=10, color=NAVY, loc="left")
    ax.grid(alpha=0.25)
    fig.text(0.5, 0.005, "Totals and counts are published figures; the minute-by-minute shape is simulated.", ha="center", fontsize=7.5, style="italic", color="#555")
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    fig.savefig(ROOT / "outputs/fig_timeline.png", dpi=170)
    plt.close(fig)


def loss():
    f = load_facts()
    intl, dom, swf, rec = f["atm_overseas_inr_crore"]["value"], f["atm_domestic_inr_crore"]["value"], f["swift_inr_crore"]["value"], f["recovered_inr_crore"]["value"]
    fig, ax = plt.subplots(figsize=(10, 3.3))
    left = 0
    items = [(intl, RED, "ATM overseas (Visa)"), (dom, "#D9822B", "ATM India (RuPay)"), (swf - rec, "#6B4C9A", "SWIFT, not recovered"), (rec, GREEN, "SWIFT, recovered (Hong Kong freeze)")]
    for v, c, l in items:
        ax.barh(0, v, left=left, color=c, height=0.5, label=f"{l}: {v:.2f}")
        if v > 5:
            ax.text(left + v / 2, 0, f"{v:.2f}", ha="center", va="center", color="white", fontsize=9, fontweight="bold")
        left += v
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.32), ncol=2, frameon=False, fontsize=8.5)
    ax.set_xlim(0, 96)
    ax.set_yticks([])
    ax.set_xlabel("INR crore")
    ax.set_title(f"Published loss INR {left:.2f} crore; recovered INR {rec} crore; net loss about INR {left - rec:.2f} crore", loc="left", fontsize=10, color=NAVY)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(ROOT / "outputs/fig_loss.png", dpi=170)
    plt.close(fig)


if __name__ == "__main__":
    (ROOT / "outputs").mkdir(exist_ok=True)
    architecture()
    timeline()
    loss()
    print("wrote outputs/fig_architecture.png, fig_timeline.png, fig_loss.png")
