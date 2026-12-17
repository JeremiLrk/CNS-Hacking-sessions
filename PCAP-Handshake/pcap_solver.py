#!/usr/bin/env python3
"""
General-purpose WPA/WPA2 handshake cracker + CCMP decryptor + flag extractor.

Give it a capture and a wordlist; it figures out the rest:

  * reads classic .pcap (either endianness) and basic .pcapng
  * strips Radiotap (link-type 127) or raw 802.11 (link-type 105)
  * finds the SSID from a Beacon / Probe-Response
  * locates the EAPOL 4-way handshake and pulls ALL the parameters it needs
    straight out of the packets (ANonce, SNonce, AP/STA MACs, the M2 MIC and
    the EAPOL frame, and the key-descriptor version) -- nothing is hard-coded
  * runs a PBKDF2 dictionary attack to recover the passphrase
  * derives the PTK, verifies the MIC (HMAC-MD5 / HMAC-SHA1 / AES-CMAC,
    chosen from the key-descriptor version)
  * decrypts the protected CCMP (AES-CCM) data frames with the TK
  * reassembles the plaintext and scrapes out the flag

It is deliberately self-contained: standard library + `cryptography` only
(no scapy). Designed as a teaching tool for a CTF course, so the code is
heavily commented and every "magic" step is explained.

Usage:
    python3 pcap_solver.py capture.pcap -w wordlist.txt
    python3 pcap_solver.py capture.pcap -w wordlist.txt --flag-format 'cns\\{[^}]+\\}'
    python3 pcap_solver.py capture.pcap -p already_known_passphrase
    python3 pcap_solver.py capture.pcap -w wordlist.txt -v        # verbose

See README.md for the full walkthrough.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Iterator, Optional

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.hazmat.primitives.cmac import CMAC
    from cryptography.hazmat.primitives.ciphers import algorithms
    _HAVE_CRYPTO = True
except Exception:  # pragma: no cover - only when dependency missing
    _HAVE_CRYPTO = False


# ---------------------------------------------------------------------------
# Pretty printing
# ---------------------------------------------------------------------------
VERBOSE = False


def log(msg: str = "") -> None:
    print(msg)


def vlog(msg: str) -> None:
    if VERBOSE:
        print(msg)


def die(msg: str) -> "None":
    print(f"[!] {msg}", file=sys.stderr)
    raise SystemExit(1)


# ===========================================================================
# 1. CAPTURE FILE READING  (classic pcap + minimal pcapng)
# ===========================================================================
# A capture is just "list of (link_type, raw_link_layer_bytes)". We normalise
# both pcap and pcapng down to that so the 802.11 code never cares which it is.

LINKTYPE_ETHERNET = 1
LINKTYPE_IEEE802_11 = 105
LINKTYPE_RADIOTAP = 127
LINKTYPE_PPI = 192  # treated like radiotap-ish; header len at a known offset


@dataclass
class Packet:
    link_type: int
    data: bytes          # link-layer bytes (radiotap/PPI header still attached)
    index: int           # position in the file, for human-friendly messages


def _read_pcap_classic(buf: bytes) -> list[Packet]:
    magic = buf[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"            # little-endian, microsecond
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"            # big-endian, microsecond
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"            # little-endian, nanosecond
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"            # big-endian, nanosecond
    else:
        raise ValueError("not a classic pcap file")

    # Global header is 24 bytes; link type is the last 4-byte field.
    link_type = struct.unpack_from(endian + "I", buf, 20)[0]
    off = 24
    out: list[Packet] = []
    idx = 0
    n = len(buf)
    while off + 16 <= n:
        # record header: ts_sec, ts_usec, incl_len, orig_len
        incl_len = struct.unpack_from(endian + "I", buf, off + 8)[0]
        off += 16
        if off + incl_len > n:
            break
        out.append(Packet(link_type, buf[off:off + incl_len], idx))
        off += incl_len
        idx += 1
    return out


def _read_pcapng(buf: bytes) -> list[Packet]:
    # Minimal pcapng: walk blocks, remember each interface's link type (IDB),
    # emit Enhanced/Simple Packet Blocks. Section header tells us endianness.
    out: list[Packet] = []
    off = 0
    endian = "<"
    iface_linktypes: list[int] = []
    n = len(buf)
    idx = 0
    while off + 12 <= n:
        block_type = struct.unpack_from("<I", buf, off)[0]
        if block_type == 0x0A0D0D0A:  # Section Header Block -> read byte-order magic
            bom = struct.unpack_from("<I", buf, off + 8)[0]
            endian = "<" if bom == 0x1A2B3C4D else ">"
            iface_linktypes = []
        block_type = struct.unpack_from(endian + "I", buf, off)[0]
        block_len = struct.unpack_from(endian + "I", buf, off + 4)[0]
        if block_len < 12 or off + block_len > n:
            break
        body = buf[off + 8: off + block_len - 4]
        if block_type == 0x00000001:  # Interface Description Block
            lt = struct.unpack_from(endian + "H", body, 0)[0]
            iface_linktypes.append(lt)
        elif block_type == 0x00000006:  # Enhanced Packet Block
            iface_id = struct.unpack_from(endian + "I", body, 0)[0]
            cap_len = struct.unpack_from(endian + "I", body, 12)[0]
            data = body[20:20 + cap_len]
            lt = iface_linktypes[iface_id] if iface_id < len(iface_linktypes) else LINKTYPE_RADIOTAP
            out.append(Packet(lt, data, idx)); idx += 1
        elif block_type == 0x00000003:  # Simple Packet Block
            data = body[4:]
            lt = iface_linktypes[0] if iface_linktypes else LINKTYPE_RADIOTAP
            out.append(Packet(lt, data, idx)); idx += 1
        off += block_len
    return out


def read_capture(path: str) -> list[Packet]:
    with open(path, "rb") as f:
        buf = f.read()
    if len(buf) < 24:
        die(f"{path}: file too small to be a capture")
    if buf[:4] == b"\x0a\x0d\x0d\x0a":
        pkts = _read_pcapng(buf)
    else:
        try:
            pkts = _read_pcap_classic(buf)
        except ValueError as e:
            die(f"{path}: {e}")
    if not pkts:
        die(f"{path}: no packets decoded")
    return pkts


# ===========================================================================
# 2. LINK-LAYER -> 802.11 FRAME
# ===========================================================================
def to_dot11(pkt: Packet) -> Optional[bytes]:
    """Return the bare 802.11 frame bytes, or None if this link type isn't one."""
    d = pkt.data
    if pkt.link_type == LINKTYPE_RADIOTAP:
        if len(d) < 4:
            return None
        rt_len = struct.unpack_from("<H", d, 2)[0]  # radiotap length @ offset 2 (LE)
        return d[rt_len:]
    if pkt.link_type == LINKTYPE_IEEE802_11:
        return d
    if pkt.link_type == LINKTYPE_PPI:
        if len(d) < 4:
            return None
        ppi_len = struct.unpack_from("<H", d, 2)[0]
        return d[ppi_len:]
    # Ethernet / other link types carry no 802.11; ignored for handshake work.
    return None


# 802.11 Frame Control helpers -------------------------------------------------
def fc_type(frame: bytes) -> int:
    return (frame[0] >> 2) & 0x3           # 0=mgmt 1=ctrl 2=data


def fc_subtype(frame: bytes) -> int:
    return (frame[0] >> 4) & 0xF


def fc_protected(frame: bytes) -> bool:
    return bool((frame[1] >> 6) & 0x1)


def is_qos_data(frame: bytes) -> bool:
    # Data frame with QoS -> subtype has bit 0x08 set (subtypes 8..15)
    return fc_type(frame) == 2 and (fc_subtype(frame) & 0x08) != 0


def dot11_header_len(frame: bytes) -> int:
    base = 24
    if is_qos_data(frame):
        base += 2            # QoS Control field
    # Address 4 present when both To-DS and From-DS set (WDS) -- rare in CTFs.
    to_ds = frame[1] & 0x01
    from_ds = (frame[1] >> 1) & 0x01
    if to_ds and from_ds:
        base += 6
    return base


def addrs(frame: bytes) -> tuple[bytes, bytes, bytes]:
    return frame[4:10], frame[10:16], frame[16:22]  # addr1(RA), addr2(TA), addr3


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


# ===========================================================================
# 3. SSID discovery  (Beacon / Probe-Response tagged parameters)
# ===========================================================================
def find_ssid(frames: list[bytes]) -> Optional[str]:
    for f in frames:
        if fc_type(f) != 0:                      # management
            continue
        st = fc_subtype(f)
        if st not in (0x8, 0x5):                 # beacon(8) / probe-resp(5)
            continue
        # mgmt header 24 bytes, then fixed params: beacon 12, probe-resp 12
        body = f[24 + 12:]
        # tagged params: [tag(1)][len(1)][value...]; SSID is tag 0
        i = 0
        while i + 2 <= len(body):
            tag, ln = body[i], body[i + 1]
            val = body[i + 2:i + 2 + ln]
            if tag == 0:
                if ln == 0:
                    i += 2 + ln
                    continue
                try:
                    return val.decode()
                except UnicodeDecodeError:
                    return val.decode("latin-1")
            i += 2 + ln
    return None


# ===========================================================================
# 4. EAPOL 4-way handshake extraction
# ===========================================================================
LLC_SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"   # SNAP header + ethertype 0x888E


@dataclass
class EapolKey:
    msg: int                 # 1..4 (0 = unknown)
    version: int             # key-descriptor version (1=MD5 2=SHA1 3=CMAC)
    ta: bytes                # transmitter (addr2)
    ra: bytes                # receiver (addr1)
    nonce: bytes             # 32-byte key nonce
    mic: bytes               # key MIC field as captured
    eapol: bytes             # full 802.1X EAPOL frame bytes (for MIC recompute)
    key_data_len: int


def parse_eapol(frames: list[bytes]) -> list[EapolKey]:
    keys: list[EapolKey] = []
    for f in frames:
        if fc_type(f) != 2:                       # data frame
            continue
        hlen = dot11_header_len(f)
        body = f[hlen:]
        if not body.startswith(LLC_SNAP_EAPOL):
            continue
        eapol = body[8:]                          # drop LLC/SNAP
        if len(eapol) < 95 or eapol[1] != 3:      # type 3 == EAPOL-Key
            continue
        key_info = struct.unpack_from(">H", eapol, 5)[0]
        version = key_info & 0x0007
        install = (key_info >> 6) & 1
        ack = (key_info >> 7) & 1
        mic_set = (key_info >> 8) & 1
        secure = (key_info >> 9) & 1
        nonce = eapol[17:49]
        mic = eapol[81:97]
        kd_len = struct.unpack_from(">H", eapol, 97)[0] if len(eapol) >= 99 else 0
        # classify. The STA sends two MIC-bearing messages (M2, M4); they are
        # told apart by the SNonce (present in M2, zero in M4) and the Secure
        # bit (set only from M4 onward). The RSN IE in M2's key data is
        # optional in hand-built captures, so we do NOT rely on key_data_len.
        if ack and not mic_set:
            msg = 1
        elif mic_set and ack and install:
            msg = 3
        elif mic_set and not ack:
            if any(nonce) and not secure:
                msg = 2
            else:
                msg = 4
        else:
            msg = 0
        a1, a2, _ = addrs(f)
        keys.append(EapolKey(msg, version, a2, a1, nonce, mic, eapol, kd_len))
    return keys


@dataclass
class Handshake:
    ssid: str
    ap_mac: bytes            # authenticator
    sta_mac: bytes           # supplicant
    anonce: bytes
    snonce: bytes
    version: int
    mic_msg: EapolKey        # the message whose MIC we verify (M2)


def build_handshake(keys: list[EapolKey], ssid: str) -> Handshake:
    m1 = next((k for k in keys if k.msg == 1), None)
    m2 = next((k for k in keys if k.msg == 2), None)
    m3 = next((k for k in keys if k.msg == 3), None)

    if m2 is None:
        die("no EAPOL message 2 found -- cannot crack without the supplicant MIC")

    # ANonce comes from M1 (authenticator). If M1 missing, M3 carries it too.
    anonce_src = m1 or m3
    if anonce_src is None:
        die("no EAPOL message 1 or 3 found -- missing the ANonce")

    anonce = anonce_src.nonce
    snonce = m2.nonce
    # AP = transmitter of M1/M3 ; STA = transmitter of M2
    ap_mac = anonce_src.ta
    sta_mac = m2.ta
    return Handshake(ssid, ap_mac, sta_mac, anonce, snonce, m2.version, m2)


# ===========================================================================
# 5. KEY DERIVATION + MIC
# ===========================================================================
def pmk_from_passphrase(passphrase: str, ssid: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def _ptk_context(ap: bytes, sta: bytes, anonce: bytes, snonce: bytes) -> bytes:
    return (min(ap, sta) + max(ap, sta) +
            min(anonce, snonce) + max(anonce, snonce))


def prf_sha1(pmk: bytes, context: bytes, nbytes: int) -> bytes:
    """WPA/WPA2 SHA1 PRF (key-descriptor versions 1 and 2)."""
    label = b"Pairwise key expansion"
    out = b""
    i = 0
    while len(out) < nbytes:
        out += hmac.new(pmk, label + b"\x00" + context + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbytes]


def kdf_sha256(pmk: bytes, context: bytes, nbytes: int) -> bytes:
    """802.11 SHA256 KDF (key-descriptor version 3)."""
    label = b"Pairwise key expansion"
    nbits = nbytes * 8
    out = b""
    i = 1
    while len(out) < nbytes:
        out += hmac.new(pmk,
                        struct.pack("<H", i) + label + context + struct.pack("<H", nbits),
                        hashlib.sha256).digest()
        i += 1
    return out[:nbytes]


def derive_ptk(pmk: bytes, hs: Handshake, nbytes: int = 48) -> bytes:
    ctx = _ptk_context(hs.ap_mac, hs.sta_mac, hs.anonce, hs.snonce)
    if hs.version == 3:
        return kdf_sha256(pmk, ctx, nbytes)
    return prf_sha1(pmk, ctx, nbytes)


def eapol_mic(kck: bytes, eapol: bytes, version: int) -> bytes:
    """Recompute the MIC over the EAPOL frame with its MIC field zeroed."""
    zeroed = eapol[:81] + b"\x00" * 16 + eapol[97:]
    if version == 1:
        return hmac.new(kck, zeroed, hashlib.md5).digest()[:16]
    if version == 2:
        return hmac.new(kck, zeroed, hashlib.sha1).digest()[:16]
    if version == 3:
        if not _HAVE_CRYPTO:
            die("key version 3 (AES-CMAC) needs the 'cryptography' package")
        c = CMAC(algorithms.AES(kck))
        c.update(zeroed)
        return c.finalize()[:16]
    die(f"unsupported key-descriptor version {version}")


def mic_matches(passphrase: str, hs: Handshake) -> Optional[bytes]:
    """If `passphrase` is correct, return the full PTK; else None."""
    pmk = pmk_from_passphrase(passphrase, hs.ssid)
    ptk = derive_ptk(pmk, hs)
    kck = ptk[:16]
    if eapol_mic(kck, hs.mic_msg.eapol, hs.version) == hs.mic_msg.mic:
        return ptk
    return None


# ===========================================================================
# 6. DICTIONARY ATTACK
# ===========================================================================
def crack(hs: Handshake, wordlist_path: str) -> tuple[Optional[str], Optional[bytes]]:
    tried = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            pw = line.rstrip("\r\n")
            if not pw:
                continue
            tried += 1
            ptk = mic_matches(pw, hs)
            if ptk is not None:
                vlog(f"    (after {tried} candidates)")
                return pw, ptk
    vlog(f"    (exhausted {tried} candidates)")
    return None, None


# ===========================================================================
# 7. CCMP DECRYPTION
# ===========================================================================
# CCMP needs a 13-byte nonce and the AAD (authenticated header bytes). Two
# things vary between real captures and hand-built lab captures:
#   * PN byte order in the nonce (spec = PN5..PN0; some labs use PN0..PN5)
#   * whether the AAD masks the volatile FC/seq bits (spec) or not (some labs)
# We try every combination on the first frame, lock onto whatever authenticates,
# and reuse it for the rest -- so it "just works" on either kind of capture.

def _aad_variants(frame: bytes, hlen: int) -> list[bytes]:
    fc0, fc1 = frame[0], frame[1]
    a1, a2, a3 = addrs(frame)
    seq = frame[22:24]
    qos = frame[24:26] if is_qos_data(frame) else b""

    raw = bytes([fc0, fc1]) + a1 + a2 + a3 + seq + qos
    # spec-masked variant: mask retry/pwrmgmt/moredata in FC, subtype low bits,
    # and the sequence number (keep fragment number).
    m_fc0 = fc0 & 0x8F
    m_fc1 = fc1 & 0xC7
    m_seq = bytes([seq[0] & 0x0F, 0x00])
    m_qos = bytes([qos[0], 0x00]) if qos else b""
    masked = bytes([m_fc0, m_fc1]) + a1 + a2 + a3 + m_seq + m_qos
    return [raw, masked]


def _nonce_variants(frame: bytes, a2: bytes, ccmp_hdr: bytes) -> list[bytes]:
    pn0, pn1, _rsv, _kid, pn2, pn3, pn4, pn5 = ccmp_hdr
    priority = bytes([frame[24] & 0x0F]) if is_qos_data(frame) else b"\x00"
    pn_spec = bytes([pn5, pn4, pn3, pn2, pn1, pn0])      # 802.11 standard
    pn_tx = bytes([pn0, pn1, pn2, pn3, pn4, pn5])        # transmission order
    return [priority + a2 + pn_spec, priority + a2 + pn_tx]


class CcmpDecryptor:
    def __init__(self, tk: bytes):
        self.aesccm = AESCCM(tk, tag_length=8)
        self._aad_idx: Optional[int] = None
        self._nonce_idx: Optional[int] = None

    def decrypt(self, frame: bytes) -> Optional[bytes]:
        if fc_type(frame) != 2 or not fc_protected(frame):
            return None
        hlen = dot11_header_len(frame)
        body = frame[hlen:]
        if len(body) < 8 + 8:
            return None
        ccmp_hdr = body[:8]
        ct = body[8:]
        a1, a2, a3 = addrs(frame)

        aads = _aad_variants(frame, hlen)
        nonces = _nonce_variants(frame, a2, ccmp_hdr)

        combos: Iterator[tuple[int, int]]
        if self._aad_idx is not None:
            combos = iter([(self._aad_idx, self._nonce_idx)])  # locked
        else:
            combos = ((ai, ni) for ai in range(len(aads)) for ni in range(len(nonces)))

        for ai, ni in combos:
            try:
                pt = self.aesccm.decrypt(nonces[ni], ct, aads[ai])
            except Exception:
                continue
            if self._aad_idx is None:
                self._aad_idx, self._nonce_idx = ai, ni
                vlog(f"    CCMP locked: AAD={'raw' if ai==0 else 'masked'}, "
                     f"PN={'spec' if ni==0 else 'tx-order'}")
            return pt
        return None


# ===========================================================================
# 8. PLAINTEXT -> PAYLOAD  (LLC/SNAP -> IPv4 -> TCP/UDP)
# ===========================================================================
def l3_payload(plaintext: bytes) -> Optional[bytes]:
    """Strip LLC/SNAP + IPv4 + TCP/UDP; return the application payload."""
    if len(plaintext) < 8:
        return None
    ethertype = struct.unpack_from(">H", plaintext, 6)[0]
    if ethertype != 0x0800:               # only IPv4 handled
        return None
    ip = plaintext[8:]
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    total_len = struct.unpack_from(">H", ip, 2)[0]
    ip = ip[:total_len] if 0 < total_len <= len(ip) else ip
    if proto == 6:                        # TCP
        if len(ip) < ihl + 20:
            return None
        data_off = (ip[ihl + 12] >> 4) * 4
        return ip[ihl + data_off:]
    if proto == 17:                       # UDP
        if len(ip) < ihl + 8:
            return None
        return ip[ihl + 8:]
    return None


# ===========================================================================
# 9. FLAG EXTRACTION
# ===========================================================================
# prefix of >=2 word chars, body printable ASCII without braces/controls/high
# bytes -- tight enough to skip binary garbage that happens to contain "x{..}"
DEFAULT_FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,16}\{[^\x00-\x1f\x7f-\xff{}]{1,100}\}")


def scrape_flags(blobs: list[bytes], pattern: re.Pattern) -> list[str]:
    seen: list[str] = []
    for b in blobs:
        for m in pattern.finditer(b):
            s = m.group(0).decode("latin-1")
            if s not in seen:
                seen.append(s)
    return seen


# ===========================================================================
# LIBRARY ENTRY (used by the unified dispatcher solve.py)
# ===========================================================================
def solve_wpa2(path, wordlist=None, passphrase=None, ssid=None,
               flag_format=None):
    """Crack + decrypt a WPA2 capture and return the flag.

    Returns a dict {flag, all_flags, ssid, passphrase, decrypted, protected}.
    Raises ValueError on an unrecoverable problem. This reuses the same
    building blocks as main(); main()'s behaviour is unchanged.
    """
    if not _HAVE_CRYPTO:
        raise ValueError("needs the 'cryptography' package")
    if not wordlist and not passphrase:
        raise ValueError("WPA2 needs a wordlist or a known passphrase")
    if flag_format is None:
        flag_re = DEFAULT_FLAG_RE
    elif isinstance(flag_format, bytes):
        flag_re = re.compile(flag_format)
    else:
        flag_re = re.compile(flag_format.encode())

    pkts = read_capture(path)
    frames = [fr for p in pkts if (fr := to_dot11(p)) is not None and len(fr) >= 10]
    ssid = ssid or find_ssid(frames)
    if not ssid:
        raise ValueError("no SSID in capture; pass ssid=")
    hs = build_handshake(parse_eapol(frames), ssid)
    if passphrase:
        ptk = mic_matches(passphrase, hs)
        if ptk is None:
            raise ValueError("passphrase does not match the handshake MIC")
        pw = passphrase
    else:
        pw, ptk = crack(hs, wordlist)
        if pw is None:
            raise ValueError("passphrase not found in wordlist")

    dec = CcmpDecryptor(ptk[32:48])
    plaintexts, payloads, n_ok, n_prot = [], [], 0, 0
    for fr in frames:
        if fc_type(fr) == 2 and fc_protected(fr):
            n_prot += 1
            pt = dec.decrypt(fr)
            if pt is None:
                continue
            n_ok += 1
            plaintexts.append(pt)
            pl = l3_payload(pt)
            if pl:
                payloads.append(pl)
    flags = scrape_flags(payloads + plaintexts, flag_re)
    return {"flag": flags[0] if flags else None, "all_flags": flags,
            "ssid": ssid, "passphrase": pw, "decrypted": n_ok,
            "protected": n_prot}


# ===========================================================================
# MAIN
# ===========================================================================
def main(argv: Optional[list[str]] = None) -> int:
    global VERBOSE
    ap = argparse.ArgumentParser(
        description="WPA/WPA2 handshake cracker + CCMP decryptor + flag extractor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("capture", help="path to .pcap / .pcapng")
    ap.add_argument("-w", "--wordlist", help="passphrase candidates, one per line")
    ap.add_argument("-p", "--passphrase", help="skip cracking; use this passphrase")
    ap.add_argument("--ssid", help="override SSID (if no beacon in capture)")
    ap.add_argument("--flag-format", help="regex for the flag (bytes); "
                    r"default matches word\{...\}")
    ap.add_argument("--dump", action="store_true",
                    help="print every decrypted application payload")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    VERBOSE = args.verbose
    if not _HAVE_CRYPTO:
        die("this tool needs the 'cryptography' package  (pip install cryptography)")
    if not args.wordlist and not args.passphrase:
        die("give a wordlist (-w) or a known passphrase (-p)")

    flag_re = re.compile(args.flag_format.encode()) if args.flag_format else DEFAULT_FLAG_RE

    # --- read + normalise ---------------------------------------------------
    log(f"[*] reading {args.capture}")
    pkts = read_capture(args.capture)
    frames = [fr for p in pkts if (fr := to_dot11(p)) is not None and len(fr) >= 10]
    log(f"[*] {len(pkts)} packets, {len(frames)} 802.11 frames")

    # --- SSID ---------------------------------------------------------------
    ssid = args.ssid or find_ssid(frames)
    if not ssid:
        die("no SSID found in a beacon/probe-response; pass it with --ssid")
    log(f"[*] SSID: {ssid}")

    # --- handshake ----------------------------------------------------------
    keys = parse_eapol(frames)
    found = sorted({k.msg for k in keys if k.msg})
    log(f"[*] EAPOL-Key messages present: {found or 'none'}")
    hs = build_handshake(keys, ssid)
    ver_name = {1: "HMAC-MD5 (WPA/TKIP)", 2: "HMAC-SHA1 (WPA2/CCMP)",
                3: "AES-CMAC (CCMP/SHA256)"}.get(hs.version, f"v{hs.version}")
    log(f"[*] AP  {mac_str(hs.ap_mac)}   STA {mac_str(hs.sta_mac)}")
    log(f"[*] key-descriptor version {hs.version} -> MIC {ver_name}")
    vlog(f"    ANonce {hs.anonce.hex()}")
    vlog(f"    SNonce {hs.snonce.hex()}")

    # --- recover passphrase / PTK ------------------------------------------
    if args.passphrase:
        ptk = mic_matches(args.passphrase, hs)
        if ptk is None:
            die(f"passphrase '{args.passphrase}' does not match the handshake MIC")
        passphrase = args.passphrase
        log(f"[+] passphrase verified: {passphrase}")
    else:
        log(f"[*] cracking with {args.wordlist} ...")
        passphrase, ptk = crack(hs, args.wordlist)
        if passphrase is None:
            die("passphrase not found in wordlist")
        log(f"[+] passphrase FOUND: {passphrase}")

    tk = ptk[32:48]
    log(f"[+] PMK {pmk_from_passphrase(passphrase, ssid).hex()}")
    log(f"[+] PTK {ptk.hex()}")
    log(f"[+] TK  {tk.hex()}")

    # --- decrypt + scrape ---------------------------------------------------
    dec = CcmpDecryptor(tk)
    plaintexts: list[bytes] = []
    payloads: list[bytes] = []
    n_prot = n_ok = 0
    for fr in frames:
        if fc_type(fr) == 2 and fc_protected(fr):
            n_prot += 1
            pt = dec.decrypt(fr)
            if pt is None:
                continue
            n_ok += 1
            plaintexts.append(pt)
            pl = l3_payload(pt)
            if pl:
                payloads.append(pl)
                if args.dump and pl.strip():
                    log("    --- payload ---")
                    log(pl.decode("latin-1").rstrip())
    log(f"[*] decrypted {n_ok}/{n_prot} protected data frames")

    flags = scrape_flags(payloads + plaintexts, flag_re)
    log("")
    if flags:
        for fl in flags:
            log(f"[+] FLAG: {fl}")
    else:
        log("[!] no flag matched. Try --dump to inspect traffic, or "
            "--flag-format with a custom regex.")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
