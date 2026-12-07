#!/usr/bin/env python3
"""csumcheck.py <pcap>: judge the TCP/UDP checksum of every IPv4 packet in a
capture taken on a host whose link has checksum offload on.

On such a link a packet may legitimately arrive unfinished: the field then
holds the folded sum of the pseudo-header (addresses, protocol, L4 length),
not complemented, and whoever puts the packet on a real wire finishes it.
tcpdump -vv calls every one of those "incorrect", so a count of its
complaints says nothing. This sorts each packet into one of four:

  full     a finished checksum that verifies
  partial  exactly the pseudo-header sum of the packet as it now is
  none     UDP with a zero checksum
  bad      anything else: a translator patched the field wrongly

A partial that was patched with the wrong delta is "bad" here, and it is the
case no receiver on a veth pair can see, because the kernel trusts it.

Prints "packets N full F partial P none Z bad B", then up to five bad ones
and up to three it could not judge because the capture holds less than the
IP header says.
Exit status 1 when there is a bad packet, 2 when the capture cannot be read.
"""
import struct
import sys


def fold(s):
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def sum16(b):
    if len(b) & 1:
        b += b"\0"
    return sum(struct.unpack("!%dH" % (len(b) // 2), b))


def main(path):
    try:
        data = open(path, "rb").read()
    except OSError as e:
        print("cannot read %s: %s" % (path, e))
        return 2
    if len(data) < 24:
        print("capture is empty")
        return 2
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        end = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        end = ">"
    else:
        print("not a pcap file")
        return 2
    linktype = struct.unpack(end + "I", data[20:24])[0]
    if linktype != 1:
        print("link type %d is not Ethernet" % linktype)
        return 2
    n = full = partial = none = bad = short = 0
    bads = []
    shorts = []
    off = 24
    while off + 16 <= len(data):
        _, _, caplen, wirelen = struct.unpack(end + "IIII", data[off:off + 16])
        f = data[off + 16:off + 16 + caplen]
        off += 16 + caplen
        l3 = 14
        et = f[12:14]
        while et in (b"\x81\x00", b"\x88\xa8") and len(f) >= l3 + 4:
            et = f[l3 + 2:l3 + 4]
            l3 += 4
        if et != b"\x08\x00" or len(f) < l3 + 20:
            continue
        ihl = (f[l3] & 0x0F) * 4
        proto = f[l3 + 9]
        if proto not in (6, 17):
            continue
        if struct.unpack("!H", f[l3 + 6:l3 + 8])[0] & 0x3FFF:
            continue  # a fragment carries no checksum of its own
        tot = struct.unpack("!H", f[l3 + 2:l3 + 4])[0]
        l4len = tot - ihl
        l4 = f[l3 + ihl:l3 + ihl + l4len]
        if len(l4) < l4len or l4len < (20 if proto == 6 else 8):
            short += 1
            if len(shorts) < 3:
                shorts.append("%s total length %d, header %d, captured %d of %d bytes" % (
                    "tcp" if proto == 6 else "udp", tot, ihl, caplen, wirelen))
            continue
        n += 1
        cso = 16 if proto == 6 else 6
        field = struct.unpack("!H", l4[cso:cso + 2])[0]
        pseudo = sum16(f[l3 + 12:l3 + 20]) + proto + l4len
        if proto == 17 and field == 0:
            none += 1
        elif fold(pseudo + sum16(l4)) == 0xFFFF:
            full += 1
        elif field == fold(pseudo):
            partial += 1
        else:
            bad += 1
            if len(bads) < 5:
                src = ".".join(map(str, f[l3 + 12:l3 + 16]))
                dst = ".".join(map(str, f[l3 + 16:l3 + 20]))
                sp, dp = struct.unpack("!HH", l4[:4])
                bads.append("%s %s:%d > %s:%d len %d field 0x%04x (a partial would be 0x%04x)" % (
                    "tcp" if proto == 6 else "udp", src, sp, dst, dp, l4len, field, fold(pseudo)))
    print("packets %d full %d partial %d none %d bad %d%s" % (
        n, full, partial, none, bad, " truncated %d" % short if short else ""))
    for b in bads:
        print("bad: " + b)
    for b in shorts:
        print("truncated: " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
