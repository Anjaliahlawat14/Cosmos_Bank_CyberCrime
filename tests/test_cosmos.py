import base64
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import config_decoder  # noqa: E402
import dns_auth_check  # noqa: E402
import header_analyzer  # noqa: E402
import switch_analyzer  # noqa: E402
from common import classify_ip, levenshtein, load_facts  # noqa: E402


def test_levenshtein_and_ip_class():
    assert levenshtein("novapay-systems", "novapay-systerns") == 2
    assert "RFC 5737" in classify_ip("203.0.113.5")
    assert "RFC 1918" in classify_ip("10.4.4.9")


def test_all_phishing_samples_flagged():
    for eml in sorted((ROOT / "data/emails").glob("*.eml")):
        assert header_analyzer.analyse(eml)["verdict"] == "MALICIOUS", eml.name


def test_sample2_authenticates_but_is_malicious():
    r = header_analyzer.analyse(ROOT / "data/emails/sample2_patch_macro_attachment.eml")
    assert r["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert r["attachments"][0]["filename"].endswith(".docm")


def test_victim_domain_has_weak_dmarc():
    pts, notes = dns_auth_check.grade(dns_auth_check.get_records("cosmosbank.example", False, []))
    assert pts < 50 and any("p=none" in n for n in notes)


def test_config_decoder_recovers_key():
    blob = base64.b64decode((ROOT / "data/malware/config_blob.b64").read_text().strip())
    key, cfg = config_decoder.brute_force(blob)
    assert key == 0x6C and cfg["profile"] == "SHADOW-SWITCH-SIM"


def test_simulation_reconciles_with_published_facts():
    f = load_facts()
    r = switch_analyzer.analyse()
    published_atm = f["atm_overseas_inr_crore"]["value"] + f["atm_domestic_inr_crore"]["value"]
    assert r["orphan_approvals"] == f["atm_total_inr_million"]["txns"] == 14849
    assert abs(r["orphan_inr"] / 1e7 - published_atm) < 1e-6
    assert r["unknown_cards_distinct"] == f["cloned_international_cards"]["value"] == 450
    assert r["unknown_card_approvals"] == f["atm_overseas_inr_crore"]["txns"]
    total = published_atm + f["swift_inr_crore"]["value"]
    assert abs(total - f["total_stolen_inr_crore"]["value"]) < 1e-9


def test_detection_has_no_false_positives_and_is_fast():
    r = switch_analyzer.analyse()
    assert r["false_positives_r1"] == 0
    assert r["alarm_delay_s"] is not None and r["alarm_delay_s"] < 300
    assert r["orphan_median_latency_ms"] < 400 < r["legit_median_latency_ms"]
