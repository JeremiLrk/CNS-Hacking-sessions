#!/usr/bin/env python3
"""
Solver for HTTP-based "port knocking" CTF challenges.

Classic port knocking: a firewall keeps a port closed until the client sends a
secret, ordered sequence of connection attempts to other ("closed") ports;
only then is the real port opened for a short time. These CTF challenges
*simulate* that over HTTP:

    GET /knock/<port>   == one knock
    GET /flag           == the protected service (default-dropped until opened)

Rules that matter (and that this tool respects):
  * the knocks must arrive IN ORDER,
  * all within `seq_timeout` seconds of each other,
  * and /flag must be requested within `cmd_timeout` seconds after the last
    knock -- so we fire the knocks and grab /flag back-to-back, no sleeping.

Three modes:
  solve     you know the sequence -> knock it and read the flag
  discover  find the knock service(s) on a host (scan a port range)
  brute     you know the candidate knock ports but not the order -> search

Standard library only (urllib); no third-party packages.

Examples:
  python3 knock_solver.py solve    --url http://host:50023 --seq 9001,9002,9003
  python3 knock_solver.py discover --host host --ports 50000-50100
  python3 knock_solver.py brute    --url http://host:50012 --pool 9001-9010 --max-len 3
"""

from __future__ import annotations

import argparse
import itertools
import re
import sys
import time
from http.cookiejar import CookieJar
from urllib import request, error

DEFAULT_FLAG_RE = r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}"
DEFAULT_KNOCK_PATH = "/knock/{port}"
DEFAULT_FLAG_PATH = "/flag"
# substrings that mark "this looks like a knock firewall", used by discover
FIREWALL_HINTS = re.compile(r"firewall|drop|forbidden|filtered|closed|knock|behind",
                            re.I)
KNOCK_OK_HINTS = re.compile(r"knock|received|accept", re.I)


# ---------------------------------------------------------------------------
# tiny HTTP client that keeps a cookie session (some challenges track the knock
# progress per session rather than per source IP)
# ---------------------------------------------------------------------------
class Client:
    def __init__(self, base: str, timeout: float = 4.0):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.opener = request.build_opener(
            request.HTTPCookieProcessor(CookieJar()))

    def get(self, path: str) -> tuple[int | None, str]:
        url = self.base + path
        req = request.Request(url, headers={"User-Agent": "knock-solver/1.0"})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.getcode(), r.read().decode("utf-8", "replace")
        except error.HTTPError as e:                 # 4xx/5xx still carry a body
            return e.code, e.read().decode("utf-8", "replace")
        except Exception as e:                       # refused / timeout / DNS
            return None, f"{type(e).__name__}: {e}"


# ---------------------------------------------------------------------------
# core: knock a sequence, then immediately read the flag path
# ---------------------------------------------------------------------------
def knock_sequence(cli: Client, seq: list[int], knock_path: str,
                   flag_path: str, reset_path: str | None = None,
                   verbose: bool = False) -> tuple[int | None, str]:
    if reset_path:
        cli.get(reset_path)                          # clear any partial progress
    for p in seq:
        code, body = cli.get(knock_path.format(port=p))
        if verbose:
            print(f"    knock {p:>5} -> {code} {body.strip()[:60]}")
    # grab the flag endpoint back-to-back (timing-sensitive)
    return cli.get(flag_path)


def find_flag(text: str, flag_re: re.Pattern) -> str | None:
    m = flag_re.search(text)
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# mode: solve (sequence known)
# ---------------------------------------------------------------------------
def mode_solve(args) -> int:
    seq = parse_ports(args.seq)
    flag_re = re.compile(args.flag_format)
    cli = Client(args.url, args.timeout)
    print(f"[*] {args.url}  seq={seq}")
    code, body = knock_sequence(cli, seq, args.knock_path, args.flag_path,
                                args.reset_path, verbose=True)
    print(f"[*] {args.flag_path} -> HTTP {code}")
    flag = find_flag(body, flag_re)
    if flag:
        print(f"[+] FLAG: {flag}")
        return 0
    print(f"[!] no flag in response:\n    {body.strip()[:200]}")
    return 2


# ---------------------------------------------------------------------------
# mode: discover (find knock services on a host)
# ---------------------------------------------------------------------------
def mode_discover(args) -> int:
    ports = parse_ports(args.ports)
    flag_re = re.compile(args.flag_format)
    found = []
    print(f"[*] scanning {args.host} ports {ports[0]}..{ports[-1]} "
          f"({args.scheme})")
    for p in ports:
        base = f"{args.scheme}://{args.host}:{p}"
        cli = Client(base, timeout=args.timeout)
        kcode, kbody = cli.get(args.knock_path.format(port=args.probe_knock))
        if kcode is None:
            continue                                 # port closed / no HTTP
        fcode, fbody = cli.get(args.flag_path)
        looks_knock = (kcode == 200 and KNOCK_OK_HINTS.search(kbody)
                       and (fcode != 200 or FIREWALL_HINTS.search(fbody)))
        # did a single probe knock already match (maybe no sequence needed)?
        flag = find_flag(fbody, flag_re)
        _, root = cli.get("/")
        title = root.strip().splitlines()[0][:70] if root.strip() else ""
        tag = "KNOCK?" if looks_knock else f"http {kcode}"
        print(f"  :{p}  {tag:8} {title}")
        if looks_knock or flag:
            found.append((p, title, flag))
    print()
    if not found:
        print("[!] no knock-like services found in range")
        return 2
    print("[+] candidate knock service(s):")
    for p, title, flag in found:
        extra = f"   (flag already: {flag})" if flag else ""
        print(f"    {args.scheme}://{args.host}:{p}   {title}{extra}")
    return 0


# ---------------------------------------------------------------------------
# mode: brute (ports known, order unknown)
# ---------------------------------------------------------------------------
def mode_brute(args) -> int:
    pool = parse_ports(args.pool)
    flag_re = re.compile(args.flag_format)
    lengths = range(args.min_len, args.max_len + 1)
    total = sum(len(list(itertools.permutations(pool, n))) for n in lengths)
    print(f"[*] brute {args.url}  pool={pool}  lengths={args.min_len}.."
          f"{args.max_len}  ({total} sequences)")
    tried = 0
    t0 = time.time()
    for n in lengths:
        for perm in itertools.permutations(pool, n):
            tried += 1
            cli = Client(args.url, args.timeout)     # fresh session per attempt
            code, body = knock_sequence(cli, list(perm), args.knock_path,
                                        args.flag_path, args.reset_path)
            flag = find_flag(body, flag_re)
            if flag:
                print(f"[+] sequence FOUND after {tried} tries: "
                      f"{','.join(map(str, perm))}")
                print(f"[+] FLAG: {flag}")
                return 0
            if args.delay:
                time.sleep(args.delay)
    print(f"[!] no sequence opened the flag ({tried} tried in "
          f"{time.time() - t0:.1f}s)")
    return 2


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_ports(spec: str) -> list[int]:
    """'9001,9002,9003' or '50000-50100' or a mix -> list of ints (order kept)."""
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="HTTP port-knocking CTF solver",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)

    def common(p):
        p.add_argument("--knock-path", default=DEFAULT_KNOCK_PATH,
                       help="knock URL template (default %(default)s)")
        p.add_argument("--flag-path", default=DEFAULT_FLAG_PATH,
                       help="protected path (default %(default)s)")
        p.add_argument("--flag-format", default=DEFAULT_FLAG_RE,
                       help="regex for the flag")
        p.add_argument("--timeout", type=float, default=4.0)

    s = sub.add_parser("solve", help="knock a known sequence and read the flag")
    common(s)
    s.add_argument("--url", required=True, help="base URL incl. port")
    s.add_argument("--seq", required=True, help="e.g. 9001,9002,9003")
    s.add_argument("--reset-path", help="optional path to clear knock progress")

    d = sub.add_parser("discover", help="find knock services on a host")
    common(d)
    d.add_argument("--host", required=True)
    d.add_argument("--ports", required=True, help="e.g. 50000-50100")
    d.add_argument("--scheme", default="http", choices=["http", "https"])
    d.add_argument("--probe-knock", type=int, default=9001,
                   help="a single knock port to probe with (default 9001)")

    b = sub.add_parser("brute", help="search the knock order")
    common(b)
    b.add_argument("--url", required=True)
    b.add_argument("--pool", required=True, help="candidate ports e.g. 9001-9010")
    b.add_argument("--min-len", type=int, default=1)
    b.add_argument("--max-len", type=int, default=3)
    b.add_argument("--reset-path", help="optional reset path between attempts")
    b.add_argument("--delay", type=float, default=0.0,
                   help="seconds between attempts (politeness / rate limits)")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.mode == "solve":
        return mode_solve(args)
    if args.mode == "discover":
        return mode_discover(args)
    if args.mode == "brute":
        return mode_brute(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
