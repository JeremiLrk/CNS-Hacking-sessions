"""Classic pcap reader + TCP stream reassembly (stdlib only).

Used by the TCP-based solvers (SSH, TLS). The WPA2 path in pcap_solver.py has
its own 802.11 reader and does not depend on this module.
"""
from __future__ import annotations

import struct
from collections import defaultdict


def read_pcap(path):
    """Return (linktype, [raw_link_layer_frame, ...]) for a classic pcap."""
    with open(path, "rb") as f:
        buf = f.read()
    magic = buf[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        en = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        en = ">"
    else:
        raise ValueError("not a classic pcap file")
    linktype = struct.unpack_from(en + "I", buf, 20)[0]
    off, n, pkts = 24, len(buf), []
    while off + 16 <= n:
        incl = struct.unpack_from(en + "I", buf, off + 8)[0]
        off += 16
        if off + incl > n:
            break
        pkts.append(buf[off:off + incl])
        off += incl
    return linktype, pkts


def parse_eth_ip_tcp(frame, linktype):
    """Return (src,sport,dst,dport,seq,flags,payload) for a TCP segment, else None."""
    if linktype == 1:                       # Ethernet
        if len(frame) < 14:
            return None
        eth = struct.unpack_from(">H", frame, 12)[0]
        l3 = frame[14:]
        if eth == 0x8100:                   # 802.1Q VLAN tag
            eth = struct.unpack_from(">H", frame, 16)[0]
            l3 = frame[18:]
        if eth != 0x0800:
            return None
    elif linktype == 101:                   # raw IPv4
        l3 = frame
    else:
        l3 = frame[14:]
    if len(l3) < 20 or (l3[0] >> 4) != 4:
        return None
    ihl = (l3[0] & 0xF) * 4
    if l3[9] != 6:                          # not TCP
        return None
    src = ".".join(map(str, l3[12:16]))
    dst = ".".join(map(str, l3[16:20]))
    total = struct.unpack_from(">H", l3, 2)[0]
    l3 = l3[:total] if 0 < total <= len(l3) else l3
    tcp = l3[ihl:]
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack_from(">HHI", tcp, 0)
    doff = (tcp[12] >> 4) * 4
    return (src, sport, dst, dport, seq, tcp[13], tcp[doff:])


def tcp_streams(path):
    """Reassemble TCP into per-connection directional byte streams.

    Returns a list of dicts: {'client':(ip,port), 'server':(ip,port),
    'c2s':bytes, 's2c':bytes}. Assumes clean captures (no overlaps/retransmits),
    which is the norm for these challenges, and bases each direction's offset on
    its lowest data-segment sequence number (so it is correct whether or not the
    SYN consumed a sequence number).
    """
    linktype, pkts = read_pcap(path)
    segs = defaultdict(list)                 # (src,sp,dst,dp) -> [(seq,payload)]
    client_of = {}
    order = []
    for fr in pkts:
        r = parse_eth_ip_tcp(fr, linktype)
        if not r:
            continue
        src, sp, dst, dp, seq, flags, payload = r
        conn = frozenset([(src, sp), (dst, dp)])
        if conn not in client_of:
            order.append(conn)
            # client = sender of a bare SYN (no ACK); fallback: first seen
            client_of[conn] = (src, sp) if (flags & 0x02 and not flags & 0x10) else None
        if client_of[conn] is None and (flags & 0x02 and not flags & 0x10):
            client_of[conn] = (src, sp)
        if payload:
            segs[(src, sp, dst, dp)].append((seq, payload))

    def assemble(key):
        data = segs.get(key, [])
        if not data:
            return b""
        base = min(s for s, _ in data)
        placed = {s - base: p for s, p in data}
        buf = bytearray()
        for off in sorted(placed):
            end = off + len(placed[off])
            if end > len(buf):
                buf.extend(b"\x00" * (end - len(buf)))
            buf[off:end] = placed[off]
        return bytes(buf)

    out = []
    for conn in order:
        a, b = tuple(conn)
        client = client_of[conn] or a
        server = b if client == a else a
        out.append({
            "client": client, "server": server,
            "c2s": assemble((client[0], client[1], server[0], server[1])),
            "s2c": assemble((server[0], server[1], client[0], client[1])),
        })
    return out
