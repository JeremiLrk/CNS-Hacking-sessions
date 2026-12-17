#!/usr/bin/env python3
"""
TLS weak-RSA-key solver (RSA key exchange).

For a TLS server whose certificate carries a factorable RSA key (small modulus,
or two primes close enough for Fermat), we recover the private key, decrypt the
RSA-encrypted premaster secret from the ClientKeyExchange, reproduce the TLS
key schedule, decrypt the application-data records and read the flag out of the
HTTP response.

Only RSA key exchange is attackable this way (not DHE/ECDHE -- those have no
client-encrypted secret to recover). Record protection supported: AES-CBC with
HMAC-SHA1/SHA256 (the classic TLS_RSA_WITH_AES_*_CBC_* suites), TLS 1.0-1.2.

stdlib + `cryptography`; `sympy` used only as a last-resort factoring fallback.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import struct
import sys
from math import isqrt

from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import pcaptools

# cipher suite -> (enc_key_len, mac_hash, mac_len)  [AES-CBC, RSA kex]
SUITES = {
    0x2f: (16, hashlib.sha1, 20),      # TLS_RSA_WITH_AES_128_CBC_SHA
    0x35: (32, hashlib.sha1, 20),      # TLS_RSA_WITH_AES_256_CBC_SHA
    0x3c: (16, hashlib.sha256, 32),    # TLS_RSA_WITH_AES_128_CBC_SHA256
    0x3d: (32, hashlib.sha256, 32),    # TLS_RSA_WITH_AES_256_CBC_SHA256
}
DEFAULT_FLAG_RE = rb"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}"


# ---------------- factoring ----------------
def _fermat(n, rounds=1 << 20):
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(rounds):
        b2 = a * a - n
        if b2 >= 0:
            b = isqrt(b2)
            if b * b == b2:
                return a - b, a + b
        a += 1
    return None


def _pollard_brent(n):
    import random
    if n % 2 == 0:
        return 2
    y, c, m = random.randrange(1, n), random.randrange(1, n), random.randrange(1, n)
    g = q = r = 1
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(m, r - k)):
                y = (y * y + c) % n
                q = q * abs(x - y) % n
            g = __import__("math").gcd(q, n)
            k += m
        r *= 2
    if g == n:
        while True:
            ys = (ys * ys + c) % n
            g = __import__("math").gcd(abs(x - ys), n)
            if g > 1:
                break
    return g


def factor_rsa(n, verbose=False):
    log = (lambda m: print(m)) if verbose else (lambda m: None)
    # 1. small primes
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return sp, n // sp
    # 2. Fermat (close primes -- the common CTF case)
    log("[*] trying Fermat (close primes)...")
    f = _fermat(n)
    if f:
        return f
    # 3. Pollard-Brent rho (a small-ish factor)
    log("[*] trying Pollard rho...")
    try:
        d = _pollard_brent(n)
        if 1 < d < n and n % d == 0:
            return d, n // d
    except Exception:
        pass
    # 4. sympy fallback (may be slow / infeasible for large general moduli)
    log("[*] falling back to sympy.factorint (may be slow)...")
    try:
        from sympy import factorint
        fs = factorint(n)
        ps = []
        for pr, ex in fs.items():
            ps += [pr] * ex
        if len(ps) == 2:
            return ps[0], ps[1]
    except Exception as e:
        log(f"    sympy failed: {e}")
    return None


# ---------------- TLS parsing ----------------
def _records(d):
    out, i = [], 0
    while i + 5 <= len(d):
        ct = d[i]
        ver = struct.unpack_from(">H", d, i + 1)[0]
        ln = struct.unpack_from(">H", d, i + 3)[0]
        out.append((ct, ver, d[i + 5:i + 5 + ln]))
        i += 5 + ln
    return out


def _handshakes(recs):
    blob = b"".join(b for ct, v, b in recs if ct == 22)
    hs, i = [], 0
    while i + 4 <= len(blob):
        t = blob[i]
        ln = int.from_bytes(blob[i + 1:i + 4], "big")
        hs.append((t, blob[i + 4:i + 4 + ln]))
        i += 4 + ln
    return hs


# ---------------- PRF ----------------
def _p_hash(h, secret, seed, n):
    out, a = b"", seed
    while len(out) < n:
        a = hmac.new(secret, a, h).digest()
        out += hmac.new(secret, a + seed, h).digest()
    return out[:n]


def _prf(version, secret, label, seed, n):
    if version >= 0x0303:                     # TLS 1.2: single SHA-256 P_hash
        return _p_hash(hashlib.sha256, secret, label + seed, n)
    # TLS 1.0/1.1: P_MD5(S1) XOR P_SHA1(S2)
    L = len(secret)
    half = (L + 1) // 2
    s1, s2 = secret[:half], secret[L - half:]
    x = _p_hash(hashlib.md5, s1, label + seed, n)
    y = _p_hash(hashlib.sha1, s2, label + seed, n)
    return bytes(i ^ j for i, j in zip(x, y))


def solve(path, flag_format=None, verbose=False):
    if flag_format is None:
        flag_re = re.compile(DEFAULT_FLAG_RE)
    elif isinstance(flag_format, bytes):
        flag_re = re.compile(flag_format)
    else:
        flag_re = re.compile(flag_format.encode())
    log = (lambda m: print(m)) if verbose else (lambda m: None)

    streams = pcaptools.tcp_streams(path)
    conn = next((s for s in streams
                 if _records(s["c2s"]) and _records(s["c2s"])[0][0] == 22
                 and s["c2s"][:1] == b"\x16"), None)
    if conn is None:
        raise ValueError("no TLS session found in capture")
    crecs, srecs = _records(conn["c2s"]), _records(conn["s2c"])
    chs, shs = _handshakes(crecs), _handshakes(srecs)

    client_random = server_random = enc_pms = n = e = None
    version = suite = None
    for t, b in chs:
        if t == 1:
            client_random = b[2:34]
        if t == 16:
            enc_pms = b[2:]                    # strip 2-byte length prefix
    for t, b in shs:
        if t == 2:
            version = struct.unpack_from(">H", b, 0)[0]
            server_random = b[2:34]
            o = 34
            o += 1 + b[o]
            suite = struct.unpack_from(">H", b, o)[0]
        if t == 11:
            clen = int.from_bytes(b[3:6], "big")
            cert = x509.load_der_x509_certificate(b[6:6 + clen])
            pn = cert.public_key().public_numbers()
            n, e = pn.n, pn.e
    if suite not in SUITES:
        raise ValueError(f"unsupported cipher suite {suite:#06x} "
                         "(need a TLS_RSA_WITH_AES_*_CBC_* suite)")
    enc_len, mhash, mlen = SUITES[suite]
    log(f"[*] TLS {version:#06x}  suite {suite:#06x}  RSA n={n.bit_length()} bits")

    log("[*] factoring the server's RSA modulus...")
    fac = factor_rsa(n, verbose)
    if not fac:
        raise ValueError("could not factor the RSA modulus")
    p, q = fac
    assert p * q == n
    log(f"[+] factored: p={p}")
    d = pow(e, -1, (p - 1) * (q - 1))

    m = pow(int.from_bytes(enc_pms, "big"), d, n)
    mb = m.to_bytes((n.bit_length() + 7) // 8, "big")
    if not (mb[0] == 0 and mb[1] == 2):
        raise ValueError("RSA decrypt did not yield PKCS#1 v1.5 block")
    pms = mb[mb.index(0, 2) + 1:]
    log(f"[+] premaster secret recovered ({len(pms)} bytes, ver {pms[:2].hex()})")

    master = _prf(version, pms, b"master secret",
                  client_random + server_random, 48)
    kb = _prf(version, master, b"key expansion",
              server_random + client_random, 2 * (mlen + enc_len + 16))
    o = 0
    cmac = kb[o:o + mlen]; o += mlen
    smac = kb[o:o + mlen]; o += mlen
    ckey = kb[o:o + enc_len]; o += enc_len
    skey = kb[o:o + enc_len]; o += enc_len
    civ = kb[o:o + 16]; o += 16
    siv = kb[o:o + 16]; o += 16

    # server records after its ChangeCipherSpec are encrypted
    enc, seen_ccs = [], False
    for ct, v, b in srecs:
        if ct == 20:
            seen_ccs = True
            continue
        if seen_ccs and ct in (22, 23):
            enc.append((ct, b))

    http = b""
    iv_chain = siv
    seq = 0
    for ct, b in enc:
        if version >= 0x0302:                 # TLS 1.1+: explicit per-record IV
            iv, body = b[:16], b[16:]
        else:                                  # TLS 1.0: IV chains across records
            iv, body = iv_chain, b
            iv_chain = b[-16:]
        dec = Cipher(algorithms.AES(skey), modes.CBC(iv)).decryptor()
        pt = dec.update(body) + dec.finalize()
        padlen = pt[-1]
        content = pt[:-(padlen + 1)][:-mlen]
        if ct == 23:
            http += content
        seq += 1

    mobj = flag_re.search(http)
    flag = mobj.group(0).decode("latin-1") if mobj else None
    return {"flag": flag, "version": version, "suite": suite, "http": http}


def main(argv=None):
    ap = argparse.ArgumentParser(description="TLS weak-RSA-key solver")
    ap.add_argument("capture")
    ap.add_argument("--flag-format")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    r = solve(a.capture, a.flag_format, verbose=True)
    if r["http"] and a.verbose:
        print("----- HTTP -----")
        sys.stdout.write(r["http"].decode("latin-1"))
        print()
    print(f"[+] FLAG: {r['flag']}" if r["flag"] else "[!] no flag found")
    return 0 if r["flag"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
