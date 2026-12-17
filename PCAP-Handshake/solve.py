#!/usr/bin/env python3
"""
Unified capture flag-extractor: auto-detects the challenge type and runs the
right attack, then prints the recovered flag.

Supported:
  * WPA2 handshake  (802.11 / Radiotap capture)      -> pcap_solver.solve_wpa2
  * SSH weak DH     (TCP, SSH banner, tiny exponent) -> ssh_solver.solve
  * TLS weak RSA    (TCP, TLS handshake, factorable) -> tls_solver.solve

Each individual solver is also runnable on its own (see --help there); this
dispatcher is just the single entry point that figures out which to use.

    python3 solve.py capture.pcap                 # SSH or TLS: no extra args
    python3 solve.py handshake.pcap -w words.txt  # WPA2 needs a wordlist
"""
from __future__ import annotations

import argparse
import sys

import pcaptools
import pcap_solver
import ssh_solver
import tls_solver

WIFI_LINKTYPES = {105, 127, 192}       # 802.11 / Radiotap / PPI
TCP_LINKTYPES = {1, 101}               # Ethernet / raw IPv4


def detect(path):
    """Return 'wpa2', 'ssh', 'tls', or None."""
    try:
        linktype, _ = pcaptools.read_pcap(path)
    except ValueError:
        return "wpa2"                  # pcapng etc.: let the 802.11 reader try
    if linktype in WIFI_LINKTYPES:
        return "wpa2"
    if linktype in TCP_LINKTYPES:
        for s in pcaptools.tcp_streams(path):
            if s["c2s"].startswith(b"SSH-") or s["s2c"].startswith(b"SSH-"):
                return "ssh"
            if s["c2s"][:2] == b"\x16\x03" or s["s2c"][:2] == b"\x16\x03":
                return "tls"
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Auto-detecting capture flag extractor "
                    "(WPA2 handshake / SSH weak-DH / TLS weak-RSA)")
    ap.add_argument("capture")
    ap.add_argument("-w", "--wordlist", help="WPA2: passphrase candidates")
    ap.add_argument("-p", "--passphrase", help="WPA2: known passphrase")
    ap.add_argument("--ssid", help="WPA2: override SSID")
    ap.add_argument("--max-bits", type=int, default=32,
                    help="SSH: upper bound on the weak exponent (default 32)")
    ap.add_argument("--flag-format", help="regex for the flag (all modes)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    kind = detect(a.capture)
    print(f"[*] detected challenge type: {kind or 'unknown'}")
    if kind is None:
        print("[!] could not recognise this capture (not 802.11 / SSH / TLS)")
        return 2

    if kind == "wpa2":
        if a.verbose:
            pcap_solver.VERBOSE = True
        r = pcap_solver.solve_wpa2(a.capture, a.wordlist, a.passphrase,
                                   a.ssid, a.flag_format)
        print(f"[*] SSID {r['ssid']}  passphrase {r['passphrase']}  "
              f"decrypted {r['decrypted']}/{r['protected']} frames")
    elif kind == "ssh":
        r = ssh_solver.solve(a.capture, a.max_bits, a.flag_format,
                             verbose=a.verbose)
        print(f"[*] kex {r['kex']}  cipher {r['cipher']}")
    elif kind == "tls":
        r = tls_solver.solve(a.capture, a.flag_format, verbose=a.verbose)
        print(f"[*] TLS {r['version']:#06x}  suite {r['suite']:#06x}")

    flag = r.get("flag")
    print(f"\n[+] FLAG: {flag}" if flag else "\n[!] no flag recovered")
    return 0 if flag else 2


if __name__ == "__main__":
    raise SystemExit(main())
