#!/usr/bin/env python3
"""Decode the LACPDUs in a pcap, one line each, for the LACP labs to assert on.

    lacpdump.py <pcap>            every LACPDU
    lacpdump.py <pcap> <src-mac>  only those sent from that MAC

Each line:

    <seconds> <src> len=<frame bytes> v<version> \
        actor=<sysprio>,<system>,<key>,<portprio>,<port>,<flags> \
        partner=<sysprio>,<system>,<key>,<portprio>,<port>,<flags> \
        collector=<max delay>

<flags> are the eight state bits in wire order, a letter when set and a dash
when clear: Activity, Fast timeout, aGgregation, Synchronization, Collecting,
Distributing, defaulted, expired. A link carries traffic at "..GSCD--" on both
ends. Seconds count from the first frame in the file.

A slow-protocol frame that is not a well-formed LACPDU (IEEE 802.1AX 6.4.2:
subtype 1, the three TLVs at their fixed offsets and lengths, a terminator) is
printed as "<seconds> <src> MALFORMED <why>": a lab asserts there are none.
"""
import struct
import sys

from scapy.all import rdpcap, raw  # noqa: E402

SLOW = 0x8809
DST = bytes.fromhex("0180c2000002")


def mac(b):
    return ":".join("%02x" % x for x in b)


def flags(v):
    return "".join(c if v & (1 << i) else "-" for i, c in enumerate("AFGSCDde"))


def info(b):
    sysprio, system, key, portprio, port, state = struct.unpack("!H6sHHHB", b[:15])
    return "%d,%s,%d,%d,%d,%s" % (sysprio, mac(system), key, portprio, port, flags(state))


def decode(frame):
    """Returns (src, text) for a slow-protocol frame, None for anything else."""
    if len(frame) < 14:
        return None
    off = 12
    vlan = ""
    if frame[off:off + 2] == b"\x81\x00":
        vlan = " vlan=%d" % (struct.unpack("!H", frame[off + 2:off + 4])[0] & 0xfff)
        off += 4
    if struct.unpack("!H", frame[off:off + 2])[0] != SLOW:
        return None
    src = mac(frame[6:12])
    p = frame[off + 2:]
    if not p:
        return src, "MALFORMED empty"
    if p[0] != 1:
        return src, "OTHER subtype=%d" % p[0]  # a marker, for one
    if frame[0:6] != DST:
        return src, "MALFORMED dst=%s" % mac(frame[0:6])
    if len(p) < 110:
        return src, "MALFORMED short=%d" % len(p)
    if (p[2], p[3]) != (1, 20) or (p[22], p[23]) != (2, 20) or (p[42], p[43]) != (3, 16) or (p[58], p[59]) != (0, 0):
        return src, "MALFORMED tlv actor=%d/%d partner=%d/%d collector=%d/%d terminator=%d/%d" % (
            p[2], p[3], p[22], p[23], p[42], p[43], p[58], p[59])
    return src, "len=%d v%d%s actor=%s partner=%s collector=%d" % (
        len(frame), p[1], vlan, info(p[4:19]), info(p[24:39]), struct.unpack("!H", p[44:46])[0])


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    only = sys.argv[2].lower() if len(sys.argv) > 2 else None
    t0 = None
    for pkt in rdpcap(sys.argv[1]):
        d = decode(raw(pkt))
        if d is None:
            continue
        if t0 is None:
            t0 = float(pkt.time)
        if only and d[0] != only:
            continue
        print("%.3f %s %s" % (float(pkt.time) - t0, d[0], d[1]))


if __name__ == "__main__":
    main()
