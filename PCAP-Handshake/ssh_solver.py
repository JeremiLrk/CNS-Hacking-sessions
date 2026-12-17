#!/usr/bin/env python3
"""
SSH weak-ephemeral-exponent solver.

When an SSH server (or client) uses a Diffie-Hellman *ephemeral exponent* that
is far too small (e.g. a 32-bit value from a broken RNG), the DH public value
f = g^y mod p leaks the exponent: a baby-step/giant-step discrete log recovers
y in ~2^(bits/2) steps. With y we get the shared secret K = e^y mod p, derive
the SSH session keys exactly as the peers did, decrypt the channel, and read
whatever was run (e.g. the output of `cat /flag.txt`).

Generalised over the common negotiables (read from the KEXINIT):
  kex    diffie-hellman-group1-sha1 / group14-sha1 / group14-sha256
  cipher aes128-ctr / aes192-ctr / aes256-ctr / aes128-cbc / aes256-cbc
  mac    hmac-sha1 / hmac-sha2-256 / hmac-sha2-512

stdlib + `cryptography`.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import struct
import sys
from math import isqrt

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import pcaptools

# --- MODP groups (generator g = 2) ---
GROUP1 = int(  # RFC 2409, 1024-bit
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
GROUP14 = int(  # RFC 3526, 2048-bit
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

KEX = {
    "diffie-hellman-group1-sha1":  (GROUP1, hashlib.sha1),
    "diffie-hellman-group14-sha1": (GROUP14, hashlib.sha1),
    "diffie-hellman-group14-sha256": (GROUP14, hashlib.sha256),
}
CIPHERS = {  # name -> (key_len, mode)
    "aes128-ctr": (16, "ctr"), "aes192-ctr": (24, "ctr"), "aes256-ctr": (32, "ctr"),
    "aes128-cbc": (16, "cbc"), "aes256-cbc": (32, "cbc"),
}
MACS = {  # name -> (hash, len)
    "hmac-sha1": (hashlib.sha1, 20),
    "hmac-sha2-256": (hashlib.sha256, 32),
    "hmac-sha2-512": (hashlib.sha512, 64),
}

DEFAULT_FLAG_RE = rb"[A-Za-z0-9_]{2,16}\{[^}\r\n]{1,200}\}"


# --- SSH wire helpers ---
def _u32(b, o): return struct.unpack_from(">I", b, o)[0]
def rd_string(b, o):
    n = _u32(b, o); return b[o + 4:o + 4 + n], o + 4 + n
def rd_mpint(b, o):
    n = _u32(b, o); return int.from_bytes(b[o + 4:o + 4 + n], "big"), o + 4 + n
def ssh_string(b): return struct.pack(">I", len(b)) + b
def ssh_mpint(x):
    if x == 0:
        return b"\x00\x00\x00\x00"
    bb = x.to_bytes((x.bit_length() + 7) // 8, "big")
    if bb[0] & 0x80:
        bb = b"\x00" + bb
    return struct.pack(">I", len(bb)) + bb


def _namelists(kexinit_payload):
    """Parse the 10 name-lists out of a KEXINIT payload (after type+cookie)."""
    o = 1 + 16
    lists = []
    for _ in range(10):
        s, o = rd_string(kexinit_payload, o)
        lists.append(s.decode().split(","))
    return lists


def _negotiate(client_list, server_list):
    for c in client_list:                 # first client pref the server also has
        if c in server_list:
            return c
    return client_list[0]


def _split_banner_packets(data):
    nl = data.find(b"\r\n")
    banner = data[:nl]
    i = nl + 2
    pkts = []
    while i + 5 <= len(data):
        plen = _u32(data, i)
        if plen == 0 or i + 4 + plen > len(data):
            break
        padlen = data[i + 4]
        pkts.append(data[i + 5:i + 4 + plen - padlen])
        i += 4 + plen
    return banner, pkts, i


def bsgs(g, target, p, max_bits):
    """Return x in [0, 2^max_bits) with g^x = target mod p, or None."""
    bound = 1 << max_bits
    m = isqrt(bound) + 1
    table = {}
    cur = 1
    for j in range(m):
        table.setdefault(cur, j)
        cur = (cur * g) % p
    factor = pow(g, -m, p)
    gamma = target % p
    for i in range(m + 1):
        if gamma in table:
            return i * m + table[gamma]
        gamma = (gamma * factor) % p
    return None


class _CTR:
    def __init__(self, key, iv):
        self.key, self.ctr, self.ks = key, int.from_bytes(iv, "big"), bytearray()
    def _blk(self):
        b = self.ctr.to_bytes(16, "big"); self.ctr = (self.ctr + 1) & ((1 << 128) - 1)
        enc = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        return enc.update(b) + enc.finalize()
    def dec(self, data):
        out = bytearray()
        for byte in data:
            if not self.ks:
                self.ks = bytearray(self._blk())
            out.append(byte ^ self.ks.pop(0))
        return bytes(out)


def solve(path, max_bits=32, flag_format=None, verbose=False):
    if flag_format is None:
        flag_re = re.compile(DEFAULT_FLAG_RE)
    elif isinstance(flag_format, bytes):
        flag_re = re.compile(flag_format)
    else:
        flag_re = re.compile(flag_format.encode())

    streams = pcaptools.tcp_streams(path)
    conn = next((s for s in streams
                 if s["c2s"].startswith(b"SSH-") or s["s2c"].startswith(b"SSH-")),
                None)
    if conn is None:
        raise ValueError("no SSH session found in capture")
    Vc, cpk, _ = _split_banner_packets(conn["c2s"])
    Vs, spk, s_off = _split_banner_packets(conn["s2c"])
    log = (lambda m: print(m)) if verbose else (lambda m: None)
    log(f"[*] client {Vc.decode()}  server {Vs.decode()}")

    I_C = next(p for p in cpk if p and p[0] == 20)
    I_S = next(p for p in spk if p and p[0] == 20)
    kexdh_init = next(p for p in cpk if p and p[0] == 30)
    kexdh_reply = next(p for p in spk if p and p[0] == 31)
    e, _ = rd_mpint(kexdh_init, 1)
    o = 1
    K_S, o = rd_string(kexdh_reply, o)
    f, o = rd_mpint(kexdh_reply, o)

    kex = _negotiate(_namelists(I_C)[0], _namelists(I_S)[0])
    enc_s2c = _negotiate(_namelists(I_C)[3], _namelists(I_S)[3])
    mac_s2c = _negotiate(_namelists(I_C)[5], _namelists(I_S)[5])
    if kex not in KEX:
        raise ValueError(f"unsupported kex {kex}")
    p, hmod = KEX[kex]
    g = 2
    log(f"[*] kex={kex}  cipher(s2c)={enc_s2c}  mac(s2c)={mac_s2c}")

    # recover the small exponent: try the server's f, then the client's e
    log(f"[*] BSGS discrete log (<= {max_bits} bits)...")
    y = bsgs(g, f, p, max_bits)
    if y is not None:
        K = pow(e, y, p)
        log(f"[+] server exponent y = {y} ({y.bit_length()} bits)")
    else:
        x = bsgs(g, e, p, max_bits)
        if x is None:
            raise ValueError(f"no exponent <= {max_bits} bits (try --max-bits)")
        K = pow(f, x, p)
        log(f"[+] client exponent x = {x} ({x.bit_length()} bits)")

    H = hmod(ssh_string(Vc) + ssh_string(Vs) + ssh_string(I_C) + ssh_string(I_S)
             + ssh_string(K_S) + ssh_mpint(e) + ssh_mpint(f) + ssh_mpint(K)).digest()
    Kmp = ssh_mpint(K)

    def derive(letter, nbytes):
        out = hmod(Kmp + H + letter + H).digest()
        while len(out) < nbytes:
            out += hmod(Kmp + H + out).digest()
        return out[:nbytes]

    klen, cmode = CIPHERS[enc_s2c]
    mhash, mlen = MACS[mac_s2c]
    ivS = derive(b"B", 16)
    keyS = derive(b"D", klen)
    macS = derive(b"F", mhash().digest_size)

    enc_stream = conn["s2c"][s_off:]
    seq = 3                                    # KEXINIT/REPLY/NEWKEYS were 0,1,2
    pos = 0
    decrypted = []
    if cmode == "ctr":
        ctr = _CTR(keyS, ivS)
        while pos + 16 <= len(enc_stream):
            first = ctr.dec(enc_stream[pos:pos + 16])
            plen = _u32(first, 0)
            region = 4 + plen
            if region % 16 or region > len(enc_stream) - pos:
                break
            packet = first + ctr.dec(enc_stream[pos + 16:pos + region])
            pos += region + mlen               # skip trailing MAC
            decrypted.append(packet)
            seq += 1
    else:  # cbc, IV chains across packets
        iv = ivS
        while pos + 16 <= len(enc_stream):
            dec = Cipher(algorithms.AES(keyS), modes.CBC(iv)).decryptor()
            first = dec.update(enc_stream[pos:pos + 16])
            plen = _u32(first, 0)
            region = 4 + plen
            if region % 16 or region > len(enc_stream) - pos:
                break
            dec = Cipher(algorithms.AES(keyS), modes.CBC(iv)).decryptor()
            packet = dec.update(enc_stream[pos:pos + region]) + dec.finalize()
            iv = enc_stream[pos + region - 16:pos + region]
            pos += region + mlen
            decrypted.append(packet)

    texts = []
    for packet in decrypted:
        plen = _u32(packet, 0)
        padlen = packet[4]
        payload = packet[5:4 + plen - padlen]
        if not payload:
            continue
        if payload[0] in (94, 95):             # CHANNEL_DATA / EXTENDED_DATA
            off = 1 + 4 + (4 if payload[0] == 95 else 0)
            data, _ = rd_string(payload, off)
            texts.append(data)
            log(f"    channel data: {data!r}")
        else:
            texts.append(payload)

    blob = b"\n".join(texts)
    m = flag_re.search(blob)
    flag = m.group(0).decode("latin-1") if m else None
    return {"flag": flag, "kex": kex, "cipher": enc_s2c, "data": blob}


def main(argv=None):
    ap = argparse.ArgumentParser(description="SSH weak-DH-exponent solver")
    ap.add_argument("capture")
    ap.add_argument("--max-bits", type=int, default=32,
                    help="upper bound on the weak exponent (default 32)")
    ap.add_argument("--flag-format")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    r = solve(a.capture, a.max_bits, a.flag_format, verbose=True)
    print(f"[+] FLAG: {r['flag']}" if r["flag"] else "[!] no flag found")
    return 0 if r["flag"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
