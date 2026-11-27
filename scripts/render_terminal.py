#!/usr/bin/env python3
"""Render selected text outputs as terminal-style PNG captures (screenshots/)."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
FONTS = ["/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
         "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"]
JOBS = [
    ("01_header_analyzer", "$ python src/header_analyzer.py data/emails/sample2_patch_macro_attachment.eml", "header_analysis.txt", "sample2", 16),
    ("02_dns_auth_check", "$ python src/dns_auth_check.py cosmosbank.example novapay-systems.example ...", "dns_auth_check.txt", None, 30),
    ("03_whois_pivot", "$ python src/whois_lookup.py --pivot --as-of 2018-06-12 <4 domains>", "whois_lookup.txt", "PIVOT", 26),
    ("04_config_decoder", "$ python src/config_decoder.py data/malware/config_blob.b64", "config_decoder.txt", None, 30),
    ("05_switch_analyzer", "$ python src/switch_analyzer.py", "switch_analyzer.txt", None, 30),
    ("06_atm_cashout", "$ python src/atm_cashout_analyzer.py", "atm_cashout_analyzer.txt", None, 32),
    ("07_swift_analyzer", "$ python src/swift_analyzer.py", "swift_analyzer.txt", None, 30),
]


def font():
    for f in FONTS:
        if Path(f).exists():
            return ImageFont.truetype(f, 15)
    return ImageFont.load_default()


def main():
    (ROOT / "screenshots").mkdir(exist_ok=True)
    fnt = font()
    for name, cmd, src, key, maxl in JOBS:
        lines = (ROOT / "outputs" / src).read_text().splitlines()
        if key == "sample2":
            i = next(k for k, ln in enumerate(lines) if "sample2" in ln)
            lines = lines[i:i + 16]
        elif key == "PIVOT":
            i = next((k for k, ln in enumerate(lines) if "[PIVOT]" in ln), 0)
            lines = lines[max(0, i - 8):]
        lines = [cmd, ""] + [ln[:118] for ln in lines][:maxl]
        w, h = 1150, 28 + 21 * len(lines)
        img = Image.new("RGB", (w, h), "#0d1117")
        d = ImageDraw.Draw(img)
        d.rectangle((0, 0, w, 22), fill="#21262d")
        for k, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
            d.ellipse((8 + 18 * k, 6, 18 + 18 * k, 16), fill=c)
        for k, ln in enumerate(lines):
            col = "#7ee787" if ln.startswith("$") else "#f85149" if ("MALICIOUS" in ln or "[+" in ln and "RISK" not in ln and False) else "#c9d1d9"
            d.text((10, 30 + 21 * k), ln, font=fnt, fill=col)
        img.save(ROOT / "screenshots" / f"{name}.png")
        print("wrote", f"screenshots/{name}.png")


if __name__ == "__main__":
    main()
