#!/usr/bin/env python3
"""Decode the SIMULATED 'HydraRAT' configuration blob (base64 + single-byte XOR).

The key is recovered automatically: try all 256 keys and keep the one whose
output parses as JSON - the standard approach for single-byte-XOR configs.

    python src/config_decoder.py data/malware/config_blob.b64
"""
import argparse
import base64
import json
import sys


def brute_force(blob):
    for key in range(256):
        out = bytes(b ^ key for b in blob)
        try:
            return key, json.loads(out)
        except (ValueError, UnicodeDecodeError):
            continue
    return None, None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("blob_file")
    ap.add_argument("--out", help="write decoded JSON here")
    a = ap.parse_args(argv)
    raw = base64.b64decode(open(a.blob_file).read().strip())
    key, cfg = brute_force(raw)
    if cfg is None:
        print("[-] no single-byte XOR key produced valid JSON")
        return 1
    print(f"[+] XOR key recovered: 0x{key:02X}  ({len(raw)} bytes)")
    print(json.dumps(cfg, indent=2))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(cfg, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
